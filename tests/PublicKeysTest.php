<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Infrastructure\Jwt\PublicKeys;
use Plugins\FirebaseCore\Infrastructure\Transport\GoogleTransport;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * The key-set fetcher, and the hand-written DER that App Check depends on.
 */
final class PublicKeysTest extends TestCase
{
    private FakeHttpClient $http;
    private PublicKeys $keys;
    private ArrayCache $cache;
    private FixedClock $clock;

    protected function setUp(): void
    {
        $this->http  = new FakeHttpClient();
        $this->clock = new FixedClock();
        $this->cache = new ArrayCache($this->clock);
        $this->keys  = new PublicKeys(new GoogleTransport($this->http), $this->cache);
    }

    // ── The ASN.1, checked against openssl ──────────────────────────────────

    #[Test]
    public function a_jwk_rebuilds_the_exact_pem_openssl_produces(): void
    {
        $real = TestKeys::rsa();

        $rebuilt = PublicKeys::jwkToPem($real['n'], $real['e']);

        // Byte-for-byte against openssl's own export of the same key. This is
        // the only honest test of hand-assembled DER: a round trip through this
        // plugin's own decoder would pass even if the structure were wrong in a
        // way openssl rejects.
        self::assertSame(
            trim($real['public']),
            trim($rebuilt),
        );
    }

    #[Test]
    public function a_rebuilt_jwk_key_actually_verifies_a_signature(): void
    {
        $real = TestKeys::rsa();

        $signature = '';
        openssl_sign('payload', $signature, $real['private'], OPENSSL_ALGO_SHA256);

        self::assertSame(
            1,
            openssl_verify(
                'payload',
                $signature,
                PublicKeys::jwkToPem($real['n'], $real['e']),
                OPENSSL_ALGO_SHA256,
            ),
            'A key rebuilt from a JWK must verify what the matching private key signed.',
        );
    }

    // ── The two response formats ────────────────────────────────────────────

    #[Test]
    public function a_jwks_response_is_parsed(): void
    {
        $real = TestKeys::rsa();

        $this->http->queue(200, [
            'keys' => [
                ['kty' => 'RSA', 'kid' => 'abc', 'n' => $real['n'], 'e' => $real['e']],
            ],
        ]);

        $keys = $this->keys->fetch(PublicKeys::APP_CHECK_URL);

        self::assertArrayHasKey('abc', $keys);
        self::assertSame(trim($real['public']), trim($keys['abc']));
    }

    #[Test]
    public function an_x509_certificate_response_is_parsed_into_public_keys(): void
    {
        $this->http->queue(200, ['cert-kid' => self::certificate()]);

        $keys = $this->keys->fetch(PublicKeys::ID_TOKEN_URL);

        self::assertArrayHasKey('cert-kid', $keys);
        // The PUBLIC KEY, extracted from the certificate — openssl_verify will
        // not accept the certificate itself.
        self::assertStringContainsString('BEGIN PUBLIC KEY', $keys['cert-kid']);
    }

    #[Test]
    public function a_non_rsa_jwks_entry_is_skipped_without_losing_the_rsa_ones(): void
    {
        $real = TestKeys::rsa();

        $this->http->queue(200, [
            'keys' => [
                ['kty' => 'EC', 'kid' => 'ec-key', 'crv' => 'P-256', 'x' => 'a', 'y' => 'b'],
                ['kty' => 'RSA', 'kid' => 'rsa-key', 'n' => $real['n'], 'e' => $real['e']],
            ],
        ]);

        $keys = $this->keys->fetch(PublicKeys::APP_CHECK_URL);

        self::assertSame(['rsa-key'], array_keys($keys));
    }

    #[Test]
    public function an_empty_key_set_is_refused_rather_than_returned(): void
    {
        $this->expectException(TokenException::class);
        // An empty set would make every token fail as "unknown kid", which
        // reads as a forged token rather than as a fetch problem.
        $this->expectExceptionMessageMatches('/zero keys/');

        $this->http->queue(200, ['keys' => []]);

        $this->keys->fetch(PublicKeys::APP_CHECK_URL);
    }

    #[Test]
    public function a_failed_fetch_blames_this_server_not_the_token(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/network or firewall problem on this server/');

        // Four 500s: the transport retries twice by default, so three responses
        // are consumed; a fourth guards against an off-by-one in the retry loop
        // silently consuming the default 200.
        $this->http->queue(500)->queue(500)->queue(500)->queue(500);

        $this->keys->fetch(PublicKeys::ID_TOKEN_URL);
    }

    // ── Caching ─────────────────────────────────────────────────────────────

    #[Test]
    public function the_key_set_is_cached_and_not_refetched(): void
    {
        $real = TestKeys::rsa();

        $this->http->queue(200, ['keys' => [
            ['kty' => 'RSA', 'kid' => 'a', 'n' => $real['n'], 'e' => $real['e']],
        ]]);

        $this->keys->fetch(PublicKeys::APP_CHECK_URL);
        $this->keys->fetch(PublicKeys::APP_CHECK_URL);
        $this->keys->fetch(PublicKeys::APP_CHECK_URL);

        self::assertSame(1, $this->http->count(), 'Only the first call should reach the network.');
    }

    #[Test]
    public function max_age_from_the_response_sets_the_cache_lifetime(): void
    {
        $real = TestKeys::rsa();

        $this->http->queue(
            200,
            ['keys' => [['kty' => 'RSA', 'kid' => 'a', 'n' => $real['n'], 'e' => $real['e']]]],
            ['cache-control' => 'public, max-age=19000, must-revalidate'],
        );

        $this->keys->fetch(PublicKeys::APP_CHECK_URL);

        $key = $this->cache->keysContaining('firebase:keys:')[0];

        self::assertSame(
            $this->clock->timestamp() + 19_000,
            $this->cache->entries[$key]['expires'],
        );
    }

    #[Test]
    public function a_max_age_of_zero_is_floored_rather_than_making_every_request_fetch(): void
    {
        $real = TestKeys::rsa();

        $this->http->queue(
            200,
            ['keys' => [['kty' => 'RSA', 'kid' => 'a', 'n' => $real['n'], 'e' => $real['e']]]],
            ['cache-control' => 'max-age=0, no-cache'],
        );

        $this->keys->fetch(PublicKeys::APP_CHECK_URL);

        $key = $this->cache->keysContaining('firebase:keys:')[0];

        // Floored at 5 minutes: a proxy that rewrites max-age to 0 must not
        // turn every token verification into a network round trip.
        self::assertSame(
            $this->clock->timestamp() + 300,
            $this->cache->entries[$key]['expires'],
        );
    }

    #[Test]
    public function a_max_age_beyond_a_day_is_capped(): void
    {
        $real = TestKeys::rsa();

        $this->http->queue(
            200,
            ['keys' => [['kty' => 'RSA', 'kid' => 'a', 'n' => $real['n'], 'e' => $real['e']]]],
            ['cache-control' => 'max-age=31536000'],
        );

        $this->keys->fetch(PublicKeys::APP_CHECK_URL);

        $key = $this->cache->keysContaining('firebase:keys:')[0];

        self::assertSame($this->clock->timestamp() + 86_400, $this->cache->entries[$key]['expires']);
    }

    #[Test]
    public function the_fetch_carries_no_authorization_header(): void
    {
        $real = TestKeys::rsa();

        $this->http->queue(200, ['keys' => [
            ['kty' => 'RSA', 'kid' => 'a', 'n' => $real['n'], 'e' => $real['e']],
        ]]);

        $this->keys->fetch(PublicKeys::APP_CHECK_URL);

        // These URLs are public and their responses are cached by
        // intermediaries. A bearer token on one lands in that cache's key space.
        self::assertNull($this->http->header('Authorization'));
    }

    /** A self-signed certificate wrapping the test key, as Google's x509 endpoints return. */
    private static function certificate(): string
    {
        $keys = TestKeys::rsa();

        $csr = openssl_csr_new(
            ['commonName' => 'securetoken.test'],
            $keys['private'],
            ['digest_alg' => 'sha256'],
        );

        self::assertNotFalse($csr, 'Could not build a test CSR.');

        $certificate = openssl_csr_sign($csr, null, $keys['private'], 1, ['digest_alg' => 'sha256']);

        self::assertNotFalse($certificate, 'Could not sign a test certificate.');

        $pem = '';
        openssl_x509_export($certificate, $pem);

        return $pem;
    }
}
