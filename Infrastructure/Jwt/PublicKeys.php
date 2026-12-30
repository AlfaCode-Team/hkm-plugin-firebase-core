<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Jwt;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;

/**
 * Google's token-signing public keys, fetched and cached.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THREE ENDPOINTS, AND TWO DIFFERENT FORMATS
 * ────────────────────────────────────────────────────────────────────────────
 * ID tokens and session cookies are verified against **x509 certificates**,
 * returned as a flat `{"<kid>": "-----BEGIN CERTIFICATE-----…"}` object. The
 * public key has to be extracted from the certificate — the certificate itself
 * is not a key and `openssl_verify` will not take one.
 *
 * App Check tokens are verified against a **JWKS**: `{"keys": [{"kid": …,
 * "n": …, "e": …}]}`, where the key is a base64url modulus and exponent and
 * there is no PEM anywhere. Turning that into something openssl accepts means
 * building the ASN.1 DER by hand. {@see self::jwkToPem()}.
 *
 * Writing one parser and pointing it at all three endpoints is the obvious
 * move and silently yields an empty key set for App Check — which then makes
 * every App Check token fail as "unknown kid" rather than as "we cannot read
 * the key set".
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE CACHE LIFETIME COMES FROM GOOGLE, NOT FROM US
 * ────────────────────────────────────────────────────────────────────────────
 * These keys rotate roughly daily and the response says exactly how long it is
 * good for in `Cache-Control: public, max-age=…`. A fixed TTL is wrong in both
 * directions: too long and every token fails for the window between rotation
 * and expiry; too short and every request pays a round trip to fetch keys that
 * had not changed.
 *
 * So `max-age` is parsed and honoured, clamped into [5 minutes, 24 hours] — the
 * floor so that a misconfigured or proxy-rewritten `max-age=0` cannot turn
 * every token verification into a network call, the ceiling because a key is
 * not trusted for longer than a day regardless of what a response claims.
 */
final class PublicKeys
{
    /** x509 certs, keyed by `kid`. Verifies ID tokens. */
    public const ID_TOKEN_URL =
        'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

    /** x509 certs, keyed by `kid`. Verifies session cookies. */
    public const SESSION_COOKIE_URL =
        'https://www.googleapis.com/identitytoolkit/v3/relyingparty/publicKeys';

    /** A JWKS. Verifies App Check tokens. */
    public const APP_CHECK_URL = 'https://firebaseappcheck.googleapis.com/v1/jwks';

    private const MIN_TTL = 300;
    private const MAX_TTL = 86_400;

    /** @var array<string, array<string, string>> in-process memo, keyed by URL */
    private array $memo = [];

    public function __construct(
        private readonly FirebaseTransportContract $transport,
        private readonly ?CachePort $cache = null,
    ) {}

    /**
     * The key set at this URL: `kid` => PEM public key.
     *
     * @return array<string, string>
     *
     * @throws TokenException
     */
    public function fetch(string $url): array
    {
        if (isset($this->memo[$url])) {
            return $this->memo[$url];
        }

        $cacheKey = 'firebase:keys:' . hash('sha256', $url);

        if ($this->cache !== null) {
            /** @var mixed $cached */
            $cached = $this->cache->get($cacheKey);

            if (\is_array($cached) && $cached !== []) {
                /** @var array<string, string> $cached */
                return $this->memo[$url] = $cached;
            }
        }

        // Unauthenticated deliberately: these are public, and attaching a
        // bearer token to a request whose response is cached by intermediaries
        // puts the token in that cache's key space.
        $response = $this->transport->public('GET', $url, retries: 2);

        if (!$response->ok()) {
            throw TokenException::notMinted(\sprintf(
                'Could not fetch Google\'s token-signing keys from %s: HTTP %d. Token '
                . 'verification cannot proceed without them — this is an outbound network or '
                . 'firewall problem on this server, not a problem with the presented token.',
                $url,
                $response->status(),
            ), 'keys.fetch', ['url' => $url, 'status' => $response->status()]);
        }

        $keys = $this->parse($response->body(), $url);

        if ($keys === []) {
            throw TokenException::notMinted(\sprintf(
                'Google\'s key set at %s parsed to zero keys. Refusing to proceed: an empty key '
                . 'set makes every token fail as "unknown kid", which reads like a forged token '
                . 'rather than a fetch problem.',
                $url,
            ), 'keys.fetch', ['url' => $url]);
        }

        $this->memo[$url] = $keys;

        $this->cache?->set($cacheKey, $keys, $this->ttlFrom($response->header('cache-control')));

        return $keys;
    }

    /** Drop the cached sets, so the next verification refetches. */
    public function forget(): void
    {
        foreach ([self::ID_TOKEN_URL, self::SESSION_COOKIE_URL, self::APP_CHECK_URL] as $url) {
            $this->cache?->delete('firebase:keys:' . hash('sha256', $url));
        }

        $this->memo = [];
    }

    /**
     * @return array<string, string>
     *
     * @throws TokenException
     */
    private function parse(string $body, string $url): array
    {
        /** @var mixed $decoded */
        $decoded = json_decode($body, true);

        if (!\is_array($decoded)) {
            throw TokenException::notMinted(
                \sprintf('Google\'s key set at %s is not JSON.', $url),
                'keys.fetch',
            );
        }

        // A JWKS announces itself with a "keys" member; the x509 endpoints are
        // a flat map. Branching on the shape rather than on the URL means a
        // caller may point this at any of the three without saying which.
        if (isset($decoded['keys']) && \is_array($decoded['keys'])) {
            return $this->parseJwks($decoded['keys']);
        }

        return $this->parseCertificates($decoded, $url);
    }

    /**
     * @param array<mixed> $entries
     *
     * @return array<string, string>
     */
    private function parseJwks(array $entries): array
    {
        $keys = [];

        foreach ($entries as $entry) {
            if (!\is_array($entry)) {
                continue;
            }

            $kid = (string) ($entry['kid'] ?? '');
            $n   = (string) ($entry['n'] ?? '');
            $e   = (string) ($entry['e'] ?? '');
            $kty = (string) ($entry['kty'] ?? 'RSA');

            // Skip rather than throw on an unusable entry: a key set holding one
            // EC key alongside the RSA ones must not make the RSA ones
            // unreachable. An entirely unusable set is caught by the emptiness
            // check in fetch().
            if ($kid === '' || $n === '' || $e === '' || $kty !== 'RSA') {
                continue;
            }

            $keys[$kid] = self::jwkToPem($n, $e);
        }

        return $keys;
    }

    /**
     * @param array<mixed> $decoded
     *
     * @return array<string, string>
     */
    private function parseCertificates(array $decoded, string $url): array
    {
        $keys = [];

        foreach ($decoded as $kid => $certificate) {
            if (!\is_string($kid) || !\is_string($certificate) || $certificate === '') {
                continue;
            }

            $x509 = openssl_x509_read($certificate);

            if ($x509 === false) {
                continue;
            }

            $publicKey = openssl_pkey_get_public($x509);

            if ($publicKey === false) {
                continue;
            }

            $details = openssl_pkey_get_details($publicKey);

            if (!\is_array($details) || !isset($details['key']) || !\is_string($details['key'])) {
                continue;
            }

            // The PEM of the *public key*, extracted from the certificate.
            // openssl_verify will not accept the certificate itself.
            $keys[$kid] = $details['key'];
        }

        return $keys;
    }

    /**
     * Build an SPKI PEM public key from a JWK's base64url modulus and exponent.
     *
     * There is no openssl function for this and no PEM in a JWKS, so the DER is
     * assembled here:
     *
     *   SubjectPublicKeyInfo ::= SEQUENCE {
     *       algorithm  AlgorithmIdentifier,   -- rsaEncryption, NULL params
     *       publicKey  BIT STRING             -- wrapping RSAPublicKey
     *   }
     *   RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
     *
     * `openssl_pkey_get_public` takes the `-----BEGIN PUBLIC KEY-----` form,
     * which is exactly SPKI — not `BEGIN RSA PUBLIC KEY`, which is the bare
     * RSAPublicKey and is a different header for different bytes.
     */
    public static function jwkToPem(string $n, string $e): string
    {
        $modulus  = self::derInteger(Jwt::decode($n, 'JWK modulus'));
        $exponent = self::derInteger(Jwt::decode($e, 'JWK exponent'));

        $rsaPublicKey = self::derSequence($modulus . $exponent);

        // rsaEncryption OID 1.2.840.113549.1.1.1, with explicit NULL parameters.
        $algorithm = self::derSequence(
            "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" . "\x05\x00",
        );

        // The leading \x00 is the BIT STRING's "unused bits" count. It is always
        // zero here because the wrapped DER is a whole number of bytes, and
        // omitting it produces a key openssl rejects without saying why.
        $bitString = "\x03" . self::derLength(\strlen($rsaPublicKey) + 1) . "\x00" . $rsaPublicKey;

        $der = self::derSequence($algorithm . $bitString);

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode($der), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    /** DER INTEGER, with the sign byte ASN.1 requires. */
    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");

        if ($bytes === '') {
            $bytes = "\x00";
        }

        // ASN.1 INTEGER is signed and big-endian, so a leading byte of 0x80 or
        // more would read as negative. An RSA modulus always has its top bit
        // set, so this pad is taken every time — and omitting it yields a key
        // that openssl parses and that then verifies nothing.
        if ((\ord($bytes[0]) & 0x80) !== 0) {
            $bytes = "\x00" . $bytes;
        }

        return "\x02" . self::derLength(\strlen($bytes)) . $bytes;
    }

    private static function derSequence(string $contents): string
    {
        return "\x30" . self::derLength(\strlen($contents)) . $contents;
    }

    /** DER length: short form below 128, long form above. */
    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return \chr($length);
        }

        $bytes = '';

        for ($value = $length; $value > 0; $value >>= 8) {
            $bytes = \chr($value & 0xFF) . $bytes;
        }

        return \chr(0x80 | \strlen($bytes)) . $bytes;
    }

    /** `max-age` from a Cache-Control header, clamped. */
    private function ttlFrom(?string $cacheControl): int
    {
        if ($cacheControl === null
            || preg_match('/max-age\s*=\s*(\d+)/i', $cacheControl, $m) !== 1) {
            return self::MIN_TTL;
        }

        return max(self::MIN_TTL, min(self::MAX_TTL, (int) $m[1]));
    }
}
