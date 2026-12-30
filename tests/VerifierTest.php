<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\Project;
use Plugins\FirebaseCore\Infrastructure\Jwt\Jwt;
use Plugins\FirebaseCore\Infrastructure\Jwt\PublicKeys;
use Plugins\FirebaseCore\Infrastructure\Transport\GoogleTransport;
use Plugins\FirebaseCore\Infrastructure\Verification\FirebaseTokenVerifier;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * Token verification: every rule that decides whether a request is let in.
 *
 * Each refusal here is a token that is accepted if the corresponding check is
 * absent, which is why there is one test per check rather than one happy path.
 */
final class VerifierTest extends TestCase
{
    private const PROJECT = 'test-project';
    private const NUMBER  = '123456789012';
    private const KID     = 'test-kid';

    private FakeHttpClient $http;
    private FixedClock $clock;
    private FirebaseTokenVerifier $verifier;

    protected function setUp(): void
    {
        $this->http  = new FakeHttpClient();
        $this->clock = new FixedClock();

        $real = TestKeys::rsa();

        // Every key-set URL answers with the one test key, so a test may verify
        // any token type without caring which endpoint was consulted.
        $this->http->respondWith(static function (string $method, string $url) use ($real) {
            if (!str_contains($url, 'jwks') && !str_contains($url, 'x509') && !str_contains($url, 'publicKeys')) {
                return null;
            }

            return new \AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse(200, (string) json_encode([
                'keys' => [[
                    'kty' => 'RSA',
                    'kid' => self::KID,
                    'n'   => $real['n'],
                    'e'   => $real['e'],
                ]],
            ]));
        });

        $transport = new GoogleTransport($this->http);

        $this->verifier = new FirebaseTokenVerifier(
            Project::of(self::PROJECT, self::NUMBER),
            new PublicKeys($transport, new ArrayCache($this->clock)),
            $transport,
            $this->clock,
        );
    }

    // ── The happy paths ─────────────────────────────────────────────────────

    #[Test]
    public function a_well_formed_id_token_verifies(): void
    {
        $verified = $this->verifier->verifyIdToken($this->idToken());

        self::assertSame('user-1', $verified->uid());
        self::assertSame('password', $verified->signInProvider);
        self::assertNull($verified->tenantId);
    }

    #[Test]
    public function a_bearer_prefix_is_tolerated(): void
    {
        // Passing the raw header value is the overwhelmingly common mistake,
        // and the resulting "a JWT has three parts; this has 1" sends people
        // looking at the token rather than at their own call.
        $verified = $this->verifier->verifyIdToken('Bearer ' . $this->idToken());

        self::assertSame('user-1', $verified->uid());
    }

    #[Test]
    public function a_session_cookie_verifies_against_its_own_issuer(): void
    {
        $cookie = $this->sign([
            'iss'       => 'https://session.firebase.google.com/' . self::PROJECT,
            'aud'       => self::PROJECT,
            'sub'       => 'user-1',
            'auth_time' => $this->clock->timestamp() - 60,
            'iat'       => $this->clock->timestamp() - 60,
            'exp'       => $this->clock->timestamp() + 1209_600,
        ]);

        self::assertSame('user-1', $this->verifier->verifySessionCookie($cookie)->uid());
    }

    #[Test]
    public function an_app_check_token_verifies_against_the_project_number(): void
    {
        $token = $this->sign([
            'iss' => 'https://firebaseappcheck.googleapis.com/' . self::NUMBER,
            // A LIST, and keyed on the NUMBER rather than the id.
            'aud' => ['projects/' . self::NUMBER, 'projects/' . self::PROJECT],
            'sub' => '1:123:android:abc',
            'iat' => $this->clock->timestamp() - 10,
            'exp' => $this->clock->timestamp() + 3600,
        ]);

        self::assertSame('1:123:android:abc', $this->verifier->verifyAppCheckToken($token)->subject);
    }

    // ── The refusals, one per check ─────────────────────────────────────────

    #[Test]
    public function an_unsigned_token_is_refused_without_being_verified(): void
    {
        // `alg: none` is the classic JWT forgery. The emulator mints exactly
        // this, and this verifier refuses it in every configuration — an
        // "accept unsigned when emulated" branch is one stray environment
        // variable away from accepting forged tokens in production.
        $header  = Jwt::encode((string) json_encode(['alg' => 'none', 'typ' => 'JWT']));
        $payload = Jwt::encode((string) json_encode([
            'iss' => 'https://securetoken.google.com/' . self::PROJECT,
            'aud' => self::PROJECT,
            'sub' => 'attacker',
            'iat' => $this->clock->timestamp(),
            'exp' => $this->clock->timestamp() + 3600,
        ]));

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/RS256 only/');

        $this->verifier->verifyIdToken($header . '.' . $payload . '.');
    }

    #[Test]
    public function an_hs256_token_signed_with_the_public_key_is_refused(): void
    {
        // The other classic: the RSA public key is public, so if a verifier
        // honours `alg: HS256` it can be handed an HMAC forged with that key.
        $header  = Jwt::encode((string) json_encode(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => self::KID]));
        $payload = Jwt::encode((string) json_encode(['sub' => 'attacker']));
        $mac     = Jwt::encode(hash_hmac('sha256', $header . '.' . $payload, TestKeys::rsa()['public'], true));

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/RS256 only/');

        $this->verifier->verifyIdToken($header . '.' . $payload . '.' . $mac);
    }

    #[Test]
    public function a_token_signed_by_another_key_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/signature does not match/');

        $other = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $pem   = '';
        openssl_pkey_export($other, $pem);

        $this->verifier->verifyIdToken(Jwt::rs256($this->idClaims(), $pem, self::KID));
    }

    #[Test]
    public function a_session_cookie_is_refused_where_an_id_token_is_expected(): void
    {
        // The two are NOT interchangeable: an ID token lasts an hour and a
        // cookie up to 14 days, so accepting one for the other widens the
        // exposure window 336-fold.
        $cookie = $this->sign([
            'iss'       => 'https://session.firebase.google.com/' . self::PROJECT,
            'aud'       => self::PROJECT,
            'sub'       => 'user-1',
            'auth_time' => $this->clock->timestamp(),
            'iat'       => $this->clock->timestamp(),
            'exp'       => $this->clock->timestamp() + 1209_600,
        ]);

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/not interchangeable/');

        $this->verifier->verifyIdToken($cookie);
    }

    #[Test]
    public function a_token_for_another_project_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/is not this project/');

        $this->verifier->verifyIdToken($this->sign(
            ['aud' => 'someone-elses-project'] + $this->idClaims(),
        ));
    }

    #[Test]
    public function an_expired_token_is_refused(): void
    {
        $token = $this->idToken();

        // Past the 60-second leeway.
        $this->clock->advance(3600 + 120);

        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/expired \d+ seconds ago/');

        $this->verifier->verifyIdToken($token);
    }

    #[Test]
    public function a_token_within_the_clock_leeway_is_still_accepted(): void
    {
        $token = $this->idToken();

        // 30 seconds past expiry, inside the 60-second leeway. Without the
        // leeway a server whose clock runs slightly fast rejects tokens that
        // were minted correctly — and the symptom is "login works for some
        // users", because it depends how far into its hour their token is.
        $this->clock->advance(3600 + 30);

        self::assertSame('user-1', $this->verifier->verifyIdToken($token)->uid());
    }

    #[Test]
    public function a_token_issued_in_the_future_blames_the_clock(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/check NTP/');

        $this->verifier->verifyIdToken($this->sign([
            'iss'       => 'https://securetoken.google.com/' . self::PROJECT,
            'aud'       => self::PROJECT,
            'sub'       => 'user-1',
            'auth_time' => $this->clock->timestamp(),
            'iat'       => $this->clock->timestamp() + 600,
            'exp'       => $this->clock->timestamp() + 4200,
        ]));
    }

    #[Test]
    public function an_unknown_kid_says_the_key_set_may_be_stale(): void
    {
        $this->expectException(TokenException::class);
        // Worth distinguishing from a bad signature: Google rotates these keys,
        // so an unknown kid is usually a stale cache, not a forgery.
        $this->expectExceptionMessageMatches('/rotates these roughly daily/');

        $this->verifier->verifyIdToken(
            Jwt::rs256($this->idClaims(), TestKeys::rsa()['private'], 'some-other-kid'),
        );
    }

    #[Test]
    public function a_token_with_no_subject_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/identifies nobody/');

        $claims = $this->idClaims();
        $claims['sub'] = '';

        $this->verifier->verifyIdToken($this->sign($claims));
    }

    #[Test]
    public function an_id_token_without_auth_time_is_refused(): void
    {
        $this->expectException(TokenException::class);
        // Without auth_time a revocation check is impossible, and a token that
        // cannot answer that question is not one to trust after a revocation.
        $this->expectExceptionMessageMatches('/auth_time/');

        $claims = $this->idClaims();
        unset($claims['auth_time']);

        $this->verifier->verifyIdToken($this->sign($claims));
    }

    // ── Tenancy ─────────────────────────────────────────────────────────────

    #[Test]
    public function a_tenant_token_is_refused_where_the_default_pool_is_expected(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/default user pool/');

        $claims = $this->idClaims();
        $claims['firebase']['tenant'] = 'tenant-a';

        $this->verifier->verifyIdToken($this->sign($claims));
    }

    #[Test]
    public function a_token_from_the_wrong_tenant_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/belongs to tenant "tenant-a"; this verifier expects "tenant-b"/');

        $claims = $this->idClaims();
        $claims['firebase']['tenant'] = 'tenant-a';

        $this->verifier->verifyIdToken($this->sign($claims), 'tenant-b');
    }

    #[Test]
    public function a_matching_tenant_is_accepted_and_carried(): void
    {
        $claims = $this->idClaims();
        $claims['firebase']['tenant'] = 'tenant-a';

        $verified = $this->verifier->verifyIdToken($this->sign($claims), 'tenant-a');

        self::assertSame('tenant-a', $verified->tenantId);
    }

    // ── App Check without a project number ──────────────────────────────────

    #[Test]
    public function app_check_without_a_project_number_refuses_by_naming_the_variable(): void
    {
        $transport = new GoogleTransport($this->http);

        $verifier = new FirebaseTokenVerifier(
            // No number: it is not in the service-account JSON and cannot be
            // derived from the id.
            Project::of(self::PROJECT),
            new PublicKeys($transport, new ArrayCache($this->clock)),
            $transport,
            $this->clock,
        );

        $this->expectException(CredentialException::class);
        // Refusing beats comparing against an empty audience, which would
        // accept a token minted for any project.
        $this->expectExceptionMessageMatches('/FIREBASE_PROJECT_NUMBER/');

        $verifier->verifyAppCheckToken('whatever');
    }

    // ── Malformed input ─────────────────────────────────────────────────────

    #[Test]
    public function a_token_that_is_not_three_parts_says_so(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/three dot-separated parts; this has 1/');

        $this->verifier->verifyIdToken('not-a-jwt');
    }

    #[Test]
    public function an_empty_token_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/No token was presented/');

        $this->verifier->verifyIdToken('   ');
    }

    #[Test]
    public function a_rejected_token_is_marked_as_the_callers_fault(): void
    {
        try {
            $this->verifier->verifyIdToken($this->sign(['aud' => 'elsewhere'] + $this->idClaims()));

            self::fail('Expected the token to be rejected.');
        } catch (TokenException $e) {
            // The distinction a consumer branches on: a caller-fault rejection
            // is a 401 and does not page anybody; a mint failure is a 500 that
            // does.
            self::assertTrue($e->isCallerFault);
        }
    }

    // ── Helpers ─────────────────────────────────────────────────────────────

    /** @return array<string, mixed> */
    private function idClaims(): array
    {
        return [
            'iss'       => 'https://securetoken.google.com/' . self::PROJECT,
            'aud'       => self::PROJECT,
            'sub'       => 'user-1',
            'auth_time' => $this->clock->timestamp() - 300,
            'iat'       => $this->clock->timestamp() - 60,
            'exp'       => $this->clock->timestamp() + 3600,
            'firebase'  => ['sign_in_provider' => 'password'],
        ];
    }

    private function idToken(): string
    {
        return $this->sign($this->idClaims());
    }

    /** @param array<string, mixed> $claims */
    private function sign(array $claims): string
    {
        return Jwt::rs256($claims, TestKeys::rsa()['private'], self::KID);
    }
}
