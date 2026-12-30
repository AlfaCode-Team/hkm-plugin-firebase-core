<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\GrantedToken;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Infrastructure\Credentials\ServiceAccountKey;
use Plugins\FirebaseCore\Infrastructure\Token\ScopedAccessToken;
use Plugins\FirebaseCore\Infrastructure\Transport\GoogleTransport;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * Token caching: the expiry margin, the cache key, and cross-tenant isolation.
 */
final class TokenCacheTest extends TestCase
{
    private FakeHttpClient $http;
    private FixedClock $clock;
    private ArrayCache $cache;

    protected function setUp(): void
    {
        $this->http  = new FakeHttpClient();
        $this->clock = new FixedClock();
        $this->cache = new ArrayCache($this->clock);
    }

    #[Test]
    public function one_exchange_serves_repeated_calls_in_a_request(): void
    {
        $tokens = $this->tokens();

        $this->http->queue(200, ['access_token' => 'tok', 'expires_in' => 3599]);

        for ($i = 0; $i < 5; $i++) {
            self::assertSame('tok', $tokens->token(Scope::set(Scope::Datastore)));
        }

        // A request that writes ten documents asks for a token ten times.
        self::assertSame(1, $this->http->count());
    }

    #[Test]
    public function the_same_scopes_in_a_different_order_hit_one_cache_entry(): void
    {
        $tokens = $this->tokens();

        $this->http->queue(200, ['access_token' => 'tok', 'expires_in' => 3599]);

        $tokens->token([Scope::Database->value, Scope::UserInfoEmail->value]);
        $tokens->token([Scope::UserInfoEmail->value, Scope::Database->value]);

        self::assertSame(1, $this->http->count(), 'Order must not create a second entry.');
    }

    #[Test]
    public function a_duplicate_scope_does_not_create_a_second_entry(): void
    {
        $tokens = $this->tokens();

        $this->http->queue(200, ['access_token' => 'tok', 'expires_in' => 3599]);

        $tokens->token([Scope::Datastore->value, Scope::Datastore->value]);
        $tokens->token([Scope::Datastore->value]);

        self::assertSame(1, $this->http->count());
    }

    #[Test]
    public function different_scopes_mint_separately(): void
    {
        $tokens = $this->tokens();

        $this->http
            ->queue(200, ['access_token' => 'firestore-token', 'expires_in' => 3599])
            ->queue(200, ['access_token' => 'fcm-token', 'expires_in' => 3599]);

        self::assertSame('firestore-token', $tokens->token(Scope::set(Scope::Datastore)));
        self::assertSame('fcm-token', $tokens->token(Scope::set(Scope::Messaging)));
        self::assertSame(2, $this->http->count());
    }

    // ── The expiry margin ───────────────────────────────────────────────────

    #[Test]
    public function a_token_inside_the_expiry_margin_is_re_minted(): void
    {
        $tokens = $this->tokens();

        $this->http
            ->queue(200, ['access_token' => 'first', 'expires_in' => 3599])
            ->queue(200, ['access_token' => 'second', 'expires_in' => 3599]);

        self::assertSame('first', $tokens->token(Scope::set(Scope::Datastore)));

        // 3599 - 299 = 3300 seconds in: 299 seconds of life left, inside the
        // 300-second margin. Without the margin this token is "still valid" and
        // is attached to a request that then 401s intermittently under load,
        // because the failure depends on how long the request takes.
        $this->clock->advance(3599 - 299);

        self::assertSame('second', $tokens->token(Scope::set(Scope::Datastore)));
    }

    #[Test]
    public function a_token_outside_the_margin_is_still_served(): void
    {
        $tokens = $this->tokens();

        $this->http->queue(200, ['access_token' => 'first', 'expires_in' => 3599]);

        $tokens->token(Scope::set(Scope::Datastore));

        // 301 seconds of life left: outside the margin by one second.
        $this->clock->advance(3599 - 301);

        self::assertSame('first', $tokens->token(Scope::set(Scope::Datastore)));
        self::assertSame(1, $this->http->count());
    }

    #[Test]
    public function the_cached_ttl_has_the_margin_already_subtracted(): void
    {
        $tokens = $this->tokens();

        $this->http->queue(200, ['access_token' => 'tok', 'expires_in' => 3599]);

        $tokens->token(Scope::set(Scope::Datastore));

        $key = $this->cache->keysContaining('firebase:token:')[0];

        // Evicted before it becomes unusable, rather than fetched and then
        // discarded on every request for the last five minutes of its life.
        self::assertSame(
            $this->clock->timestamp() + 3599 - GrantedToken::DEFAULT_MARGIN,
            $this->cache->entries[$key]['expires'],
        );
    }

    #[Test]
    public function a_token_google_issues_already_inside_the_margin_blames_the_clock(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/clock is almost certainly wrong/');

        $tokens = $this->tokens();

        // Caching this would make every request mint a new one.
        $this->http->queue(200, ['access_token' => 'tok', 'expires_in' => 60]);

        $tokens->token(Scope::set(Scope::Datastore));
    }

    // ── Cross-credential isolation ──────────────────────────────────────────

    #[Test]
    public function two_projects_sharing_one_cache_do_not_share_a_token(): void
    {
        // The leak this guards: a multi-tenant deployment with one Firebase
        // project per tenant runs several of these against one shared Redis. A
        // key derived from scopes alone serves tenant A's token to tenant B.
        $a = new ScopedAccessToken(
            ServiceAccountKey::parse(
                TestKeys::serviceAccountJson('project-a', 'a@project-a.iam.gserviceaccount.com'),
                new GoogleTransport($this->http),
            ),
            $this->cache,
            $this->clock,
        );

        $b = new ScopedAccessToken(
            ServiceAccountKey::parse(
                TestKeys::serviceAccountJson('project-b', 'b@project-b.iam.gserviceaccount.com'),
                new GoogleTransport($this->http),
            ),
            $this->cache,
            $this->clock,
        );

        $this->http
            ->queue(200, ['access_token' => 'token-a', 'expires_in' => 3599])
            ->queue(200, ['access_token' => 'token-b', 'expires_in' => 3599]);

        self::assertSame('token-a', $a->token(Scope::set(Scope::Datastore)));
        self::assertSame('token-b', $b->token(Scope::set(Scope::Datastore)));

        self::assertCount(2, $this->cache->keysContaining('firebase:token:'));
    }

    #[Test]
    public function the_cache_key_holds_no_key_material(): void
    {
        $tokens = $this->tokens();

        $this->http->queue(200, ['access_token' => 'tok', 'expires_in' => 3599]);
        $tokens->token(Scope::set(Scope::Datastore));

        $key = $this->cache->keysContaining('firebase:token:')[0];

        // The key is a hash of type + email + scopes. Neither the private key
        // nor the token itself may be derivable from a cache key, which on a
        // shared Redis is visible to anything that can run KEYS.
        self::assertMatchesRegularExpression('/^firebase:token:[0-9a-f]{64}$/', $key);
    }

    // ── Invalidation ────────────────────────────────────────────────────────

    #[Test]
    public function forgetting_a_scope_set_drops_both_layers(): void
    {
        $tokens = $this->tokens();

        $this->http
            ->queue(200, ['access_token' => 'first', 'expires_in' => 3599])
            ->queue(200, ['access_token' => 'second', 'expires_in' => 3599]);

        $tokens->token(Scope::set(Scope::Datastore));

        self::assertCount(1, $this->cache->keysContaining('firebase:token:'));

        $tokens->forget(Scope::set(Scope::Datastore));

        // The shared cache is emptied, so another process does not re-read the
        // token this one just had refused.
        self::assertSame([], $this->cache->keysContaining('firebase:token:'));

        // And the in-process memo too: dropping only the shared layer would
        // have THIS request keep re-sending the refused token.
        self::assertSame('second', $tokens->token(Scope::set(Scope::Datastore)));
    }

    #[Test]
    public function forgetting_everything_clears_every_scope_set(): void
    {
        $tokens = $this->tokens();

        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(200, ['access_token' => 'b', 'expires_in' => 3599]);

        $tokens->token(Scope::set(Scope::Datastore));
        $tokens->token(Scope::set(Scope::Messaging));

        $tokens->forget();

        self::assertSame([], $this->cache->keysContaining('firebase:token:'));
    }

    // ── Reporting ───────────────────────────────────────────────────────────

    #[Test]
    public function sharing_is_reported_honestly(): void
    {
        self::assertTrue($this->tokens()->isShared());

        // Without a CachePort each process mints its own, which under PHP-FPM
        // is one exchange per request. Worth being able to say so on a status
        // page rather than discovering it in a latency graph.
        self::assertFalse(
            (new ScopedAccessToken(
                ServiceAccountKey::parse(TestKeys::serviceAccountJson(), new GoogleTransport($this->http)),
                null,
                $this->clock,
            ))->isShared(),
        );
    }

    #[Test]
    public function an_empty_scope_list_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/Refusing rather than minting an unscoped token/');

        $this->tokens()->token([]);
    }

    #[Test]
    public function a_list_of_blank_scopes_is_refused(): void
    {
        $this->expectException(TokenException::class);

        $this->tokens()->token(['', '   ']);
    }

    private function tokens(): ScopedAccessToken
    {
        return new ScopedAccessToken(
            ServiceAccountKey::parse(TestKeys::serviceAccountJson(), new GoogleTransport($this->http)),
            $this->cache,
            $this->clock,
        );
    }
}
