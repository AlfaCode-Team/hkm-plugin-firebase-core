<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\API\Contracts\AuthTokenContract;
use Plugins\FirebaseCore\API\Contracts\FirebaseAppContract;
use Plugins\FirebaseCore\API\FirebaseCore;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Infrastructure\Auth\FirebaseAuthTokens;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * Custom tokens and session cookies.
 *
 * The custom-token half is checked END TO END: the token is minted through the
 * real `LocalKeySigner`, then its signature is verified with openssl against
 * the matching public key and its claims decoded. So these are not assertions
 * about a string this plugin built — they are assertions about a JWT that
 * cryptographically verifies.
 *
 * The session-cookie half cannot be: Google mints that one, so the response is
 * necessarily a fake. What IS asserted is the shape of the request, which is
 * where this call actually goes wrong — a JSON number where Google wants a
 * duration string, or a missing tenant segment.
 */
final class AuthTokenTest extends TestCase
{
    private const PROJECT = 'test-project';
    private const EMAIL   = 'svc@test-project.iam.gserviceaccount.com';

    private FakeHttpClient $http;

    private FixedClock $clock;

    /** @var array<string, string|null> */
    private array $saved = [];

    private const ENV = [
        'FIREBASE_CREDENTIALS', 'FIREBASE_PROJECT_ID', 'FIREBASE_PROJECT_NUMBER',
        'FIREBASE_TENANT_ID', 'GOOGLE_APPLICATION_CREDENTIALS', 'APP_ENV',
        'FIRESTORE_EMULATOR_HOST', 'FIREBASE_AUTH_EMULATOR_HOST',
        'FIREBASE_DATABASE_EMULATOR_HOST', 'FIREBASE_STORAGE_EMULATOR_HOST',
        'PUBSUB_EMULATOR_HOST',
    ];

    protected function setUp(): void
    {
        $this->http  = new FakeHttpClient();
        $this->clock = new FixedClock();

        foreach (self::ENV as $key) {
            $this->saved[$key] = $_ENV[$key] ?? null;
            unset($_ENV[$key]);
        }

        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson();
    }

    protected function tearDown(): void
    {
        foreach ($this->saved as $key => $value) {
            if ($value === null) {
                unset($_ENV[$key]);
                continue;
            }

            $_ENV[$key] = $value;
        }
    }

    // ── Custom tokens ───────────────────────────────────────────────────────

    #[Test]
    public function a_custom_token_verifies_against_the_service_account_key(): void
    {
        $token = $this->tokens()->createCustomToken('user-1');

        [$header, $claims] = $this->verifyAndDecode($token);

        self::assertSame('RS256', $header['alg']);
        self::assertSame('JWT', $header['typ']);
        // The private_key_id from the service-account JSON. A client exchanging
        // the token does not need it, but its absence here would mean the
        // signer lost track of which key signed.
        self::assertSame('key-1', $header['kid']);

        self::assertSame('user-1', $claims['uid']);
        self::assertSame(self::EMAIL, $claims['iss']);
        self::assertSame(self::EMAIL, $claims['sub']);
    }

    #[Test]
    public function the_audience_is_the_identity_toolkit_service_name(): void
    {
        [, $claims] = $this->verifyAndDecode($this->tokens()->createCustomToken('user-1'));

        // Not the project id, and not a URL that resolves. A custom token with
        // the project as `aud` is refused at exchange with a message that does
        // not say why.
        self::assertSame(
            'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkitService',
            $claims['aud'],
        );
    }

    #[Test]
    public function developer_claims_are_nested_and_not_merged_at_the_top_level(): void
    {
        $token = $this->tokens()->createCustomToken('user-1', ['role' => 'editor', 'orgId' => 42]);

        [, $claims] = $this->verifyAndDecode($token);

        // THE correctness point of this whole method. Firebase reads developer
        // claims from a nested `claims` object; written at the top level they
        // are dropped in silence, and the symptom is a security rule that never
        // matches — days later, in someone else's code.
        self::assertSame(['role' => 'editor', 'orgId' => 42], $claims['claims']);
        self::assertArrayNotHasKey('role', $claims);
        self::assertArrayNotHasKey('orgId', $claims);
    }

    #[Test]
    public function no_claims_key_is_emitted_when_there_are_none(): void
    {
        [, $claims] = $this->verifyAndDecode($this->tokens()->createCustomToken('user-1'));

        self::assertArrayNotHasKey('claims', $claims);
    }

    #[Test]
    public function the_lifetime_is_exactly_what_was_asked_for(): void
    {
        [, $claims] = $this->verifyAndDecode($this->tokens()->createCustomToken('user-1', [], 900));

        self::assertSame($this->clock->timestamp(), $claims['iat']);
        self::assertSame($this->clock->timestamp() + 900, $claims['exp']);
    }

    #[Test]
    public function a_tenant_aware_app_stamps_the_tenant_into_the_token(): void
    {
        $_ENV['FIREBASE_TENANT_ID'] = 'tenant-abc';

        [, $claims] = $this->verifyAndDecode($this->tokens()->createCustomToken('user-1'));

        // Without this the user is signed into the project's DEFAULT tenant,
        // and it succeeds — which is why it is asserted rather than assumed.
        self::assertSame('tenant-abc', $claims['tenant_id']);
    }

    #[Test]
    public function a_tenantless_app_stamps_no_tenant(): void
    {
        [, $claims] = $this->verifyAndDecode($this->tokens()->createCustomToken('user-1'));

        self::assertArrayNotHasKey('tenant_id', $claims);
    }

    #[Test]
    public function a_reserved_claim_is_refused_before_anything_is_signed(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/reserved/');

        // Google refuses this at EXCHANGE, not at mint, so without the guard
        // the failure lands on the client with no mention of `sub`.
        $this->tokens()->createCustomToken('user-1', ['sub' => 'someone-else']);
    }

    #[Test]
    public function the_firebase_claim_is_reserved_too(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/firebase/');

        $this->tokens()->createCustomToken('user-1', ['firebase' => ['tenant' => 'x']]);
    }

    #[Test]
    public function an_empty_uid_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/needs a uid/');

        $this->tokens()->createCustomToken('');
    }

    #[Test]
    public function a_uid_is_limited_by_bytes_not_characters(): void
    {
        $tokens = $this->tokens();

        // 128 one-byte characters: the limit exactly, and allowed.
        self::assertNotSame('', $tokens->createCustomToken(str_repeat('a', 128)));

        // 43 three-byte characters is 129 bytes — 43 characters, so well under
        // the limit by character count and one over it by the measure Google
        // actually applies. (U+6771 is three bytes in UTF-8; Arabic letters are
        // two, which is why an earlier draft of this test passed wrongly.)
        self::assertSame(129, \strlen(str_repeat('東', 43)));

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/BYTES/');

        $tokens->createCustomToken(str_repeat('東', 43));
    }

    #[Test]
    public function a_ttl_past_an_hour_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/between 1 and 3600/');

        $this->tokens()->createCustomToken('user-1', [], 3601);
    }

    #[Test]
    public function the_maximum_ttl_is_allowed(): void
    {
        [, $claims] = $this->verifyAndDecode(
            $this->tokens()->createCustomToken('user-1', [], AuthTokenContract::MAX_CUSTOM_TOKEN_TTL),
        );

        self::assertSame($this->clock->timestamp() + 3600, $claims['exp']);
    }

    #[Test]
    public function a_zero_ttl_is_refused(): void
    {
        $this->expectException(TokenException::class);

        $this->tokens()->createCustomToken('user-1', [], 0);
    }

    #[Test]
    public function minting_a_custom_token_sends_no_request(): void
    {
        $this->tokens()->createCustomToken('user-1');

        // A signature, not a call. If this ever makes a round trip, every
        // sign-in pays for it.
        self::assertSame([], $this->http->sent);
    }

    // ── Session cookies ─────────────────────────────────────────────────────

    #[Test]
    public function a_session_cookie_is_exchanged_for_an_id_token(): void
    {
        $this->http->queue(200, ['access_token' => 'minted', 'expires_in' => 3600]);
        $this->http->queue(200, ['sessionCookie' => 'the-cookie']);

        self::assertSame('the-cookie', $this->tokens()->createSessionCookie('an-id-token', 3600));

        $call = $this->cookieCall();

        self::assertSame('POST', $call['method']);
        self::assertSame(
            'https://identitytoolkit.googleapis.com/v1/projects/test-project:createSessionCookie',
            $call['url'],
        );
        self::assertSame('an-id-token', $call['options']['json']['idToken']);
    }

    #[Test]
    public function the_duration_is_sent_as_a_string_not_a_number(): void
    {
        $this->http->queue(200, ['access_token' => 'minted', 'expires_in' => 3600]);
        $this->http->queue(200, ['sessionCookie' => 'the-cookie']);

        $this->tokens()->createSessionCookie('an-id-token', 3600);

        // The REST field is a Duration. A JSON number is rejected with an error
        // naming neither the field nor the type, which is a long afternoon.
        self::assertSame('3600', $this->cookieCall()['options']['json']['validDuration']);
    }

    #[Test]
    public function a_tenant_aware_app_posts_to_the_tenant_resource(): void
    {
        $_ENV['FIREBASE_TENANT_ID'] = 'tenant-abc';

        $this->http->queue(200, ['access_token' => 'minted', 'expires_in' => 3600]);
        $this->http->queue(200, ['sessionCookie' => 'the-cookie']);

        $this->tokens()->createSessionCookie('an-id-token', 3600);

        // Project::resource() does not carry the tenant, so this segment is
        // added by the minter. Without it the cookie is minted against the
        // default tenant and verifies — as the wrong user's tenant.
        self::assertSame(
            'https://identitytoolkit.googleapis.com/v1/projects/test-project/tenants/tenant-abc:createSessionCookie',
            $this->cookieCall()['url'],
        );
    }

    #[Test]
    public function a_response_without_a_cookie_is_a_failure_not_an_empty_string(): void
    {
        $this->http->queue(200, ['access_token' => 'minted', 'expires_in' => 3600]);
        $this->http->queue(200, ['kind' => 'identitytoolkit#SomethingElse']);

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/without a sessionCookie/');

        // Returning '' here would set an empty cookie and sign the user out on
        // their next request, looking like a session bug rather than this.
        $this->tokens()->createSessionCookie('an-id-token', 3600);
    }

    #[Test]
    public function a_failed_exchange_is_not_retried(): void
    {
        $this->http->queue(200, ['access_token' => 'minted', 'expires_in' => 3600]);
        $this->http->queue(500, ['error' => 'internal']);

        try {
            $this->tokens()->createSessionCookie('an-id-token', 3600);
            self::fail('A 500 must surface.');
        } catch (ApiException) {
            // expected
        }

        // retries: 0. A retry on a lost response mints a SECOND cookie that
        // nobody holds and that cannot be revoked on its own — session cookies
        // are revoked per user, not per cookie.
        self::assertCount(1, $this->cookieCalls());
    }

    #[Test]
    public function a_ttl_under_five_minutes_is_refused_without_a_request(): void
    {
        try {
            $this->tokens()->createSessionCookie('an-id-token', 299);
            self::fail('299 seconds is below Google\'s floor.');
        } catch (TokenException $e) {
            self::assertStringContainsString('5 minutes', $e->getMessage());
        }

        self::assertSame([], $this->http->sent);
    }

    #[Test]
    public function a_ttl_over_two_weeks_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/14 days/');

        $this->tokens()->createSessionCookie('an-id-token', AuthTokenContract::MAX_SESSION_COOKIE_TTL + 1);
    }

    #[Test]
    public function the_boundary_ttls_are_both_allowed(): void
    {
        foreach ([AuthTokenContract::MIN_SESSION_COOKIE_TTL, AuthTokenContract::MAX_SESSION_COOKIE_TTL] as $ttl) {
            $this->http = new FakeHttpClient();
            $this->http->queue(200, ['access_token' => 'minted', 'expires_in' => 3600]);
            $this->http->queue(200, ['sessionCookie' => 'ok']);

            self::assertSame('ok', $this->tokens()->createSessionCookie('an-id-token', $ttl));
        }
    }

    #[Test]
    public function an_empty_id_token_is_refused_without_a_request(): void
    {
        try {
            $this->tokens()->createSessionCookie('   ', 3600);
            self::fail('There is nothing to exchange.');
        } catch (TokenException $e) {
            self::assertStringContainsString('No ID token', $e->getMessage());
        }

        self::assertSame([], $this->http->sent);
    }

    #[Test]
    public function the_exchange_asks_for_the_identity_toolkit_scope(): void
    {
        $this->http->queue(200, ['access_token' => 'minted', 'expires_in' => 3600]);
        $this->http->queue(200, ['sessionCookie' => 'ok']);

        $this->tokens()->createSessionCookie('an-id-token', 3600);

        // The scope rides INSIDE the base64url JWT assertion, so it has to be
        // decoded: asserting on the request body as a string passes for the
        // wrong reason, because the body also contains the word in neither the
        // scope nor any useful place.
        $exchange = $this->http->sent[0];

        self::assertStringContainsString('oauth2.googleapis.com/token', $exchange['url']);

        // `form`, not `json`: the OAuth2 token endpoint takes a form-encoded
        // body, which is the detail that made an earlier draft of this test
        // read an empty string and decode nothing.
        $assertion = (string) ($exchange['options']['form']['assertion'] ?? '');

        self::assertNotSame('', $assertion);
        $claims    = $this->segment(explode('.', $assertion)[1] ?? '');

        // cloud-platform would also work, and would mint a token good for every
        // API in the project — the blast radius of a leaked token.
        self::assertSame('https://www.googleapis.com/auth/identitytoolkit', $claims['scope']);
    }

    // ── helpers ─────────────────────────────────────────────────────────────

    private function app(): FirebaseAppContract
    {
        return FirebaseCore::fromEnvironment($this->http, new ArrayCache($this->clock), $this->clock);
    }

    private function tokens(): FirebaseAuthTokens
    {
        return new FirebaseAuthTokens($this->app(), $this->clock);
    }

    /**
     * Verify the RS256 signature with the matching public key, then decode.
     *
     * openssl rather than this plugin's own decoder: a verifier sharing code
     * with the minter can agree with it about something they are both wrong
     * about.
     *
     * @return array{0: array<string, mixed>, 1: array<string, mixed>}
     */
    private function verifyAndDecode(string $token): array
    {
        $parts = explode('.', $token);

        self::assertCount(3, $parts, 'A JWT has three segments.');

        [$header, $payload, $signature] = $parts;

        $ok = openssl_verify(
            $header . '.' . $payload,
            (string) base64_decode(strtr($signature, '-_', '+/'), false),
            TestKeys::rsa()['public'],
            OPENSSL_ALGO_SHA256,
        );

        self::assertSame(1, $ok, 'The custom token does not verify against the service-account key.');

        return [$this->segment($header), $this->segment($payload)];
    }

    /** @return array<string, mixed> */
    private function segment(string $segment): array
    {
        $decoded = json_decode(
            (string) base64_decode(strtr($segment, '-_', '+/'), false),
            true,
        );

        self::assertIsArray($decoded);

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /** @return list<array{method: string, url: string, options: array<string, mixed>}> */
    private function cookieCalls(): array
    {
        return array_values(array_filter(
            $this->http->sent,
            static fn (array $c): bool => str_contains($c['url'], ':createSessionCookie'),
        ));
    }

    /** @return array{method: string, url: string, options: array<string, mixed>} */
    private function cookieCall(): array
    {
        $calls = $this->cookieCalls();

        self::assertNotSame([], $calls, 'No createSessionCookie request was sent.');

        return $calls[0];
    }
}
