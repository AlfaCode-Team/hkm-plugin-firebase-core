<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests\Support;

/**
 * A real RSA key pair, generated once per process.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY REAL KEYS AND NOT A STUBBED SIGNER
 * ────────────────────────────────────────────────────────────────────────────
 * The signing and verification code is the part of this plugin that fails
 * silently. A stub that returns "signature" proves the plumbing and nothing
 * about the cryptography: it cannot tell you that base64url was used where
 * base64 was meant, that the ASN.1 length byte is wrong for a 2048-bit modulus,
 * or that the claim set signed differs by one character from the one sent.
 *
 * So the tests sign with a genuine key and verify with `openssl_verify` — the
 * other half of the library, not this plugin's code — and a tampered claim set
 * is confirmed to fail it.
 *
 * 2048 bits because that is what Google issues, and because the DER length
 * encoding takes its long form at this size: a 1024-bit modulus would pass a
 * test that a 2048-bit one fails, which is the wrong way round.
 */
final class TestKeys
{
    private static ?array $pair = null;

    /** @return array{private: string, public: string, n: string, e: string} */
    public static function rsa(): array
    {
        if (self::$pair !== null) {
            return self::$pair;
        }

        $resource = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);

        if ($resource === false) {
            throw new \RuntimeException('Could not generate a test RSA key: ' . openssl_error_string());
        }

        $private = '';
        openssl_pkey_export($resource, $private);

        $details = openssl_pkey_get_details($resource);

        if (!\is_array($details) || !isset($details['key'], $details['rsa']['n'], $details['rsa']['e'])) {
            throw new \RuntimeException('Could not read the generated key details.');
        }

        return self::$pair = [
            'private' => $private,
            'public'  => (string) $details['key'],
            // The raw big-endian bytes, as a JWK carries them base64url-encoded.
            'n'       => self::base64Url((string) $details['rsa']['n']),
            'e'       => self::base64Url((string) $details['rsa']['e']),
        ];
    }

    /**
     * The same private key with its newlines mangled into `\n` escapes.
     *
     * This is what a key looks like after a round trip through a .env file, a
     * Kubernetes secret, or a CI variable — the failure the credential parser
     * exists to repair.
     */
    public static function manglePem(string $pem): string
    {
        return str_replace("\n", '\\n', $pem);
    }

    /** A service-account JSON document holding this key. */
    public static function serviceAccountJson(
        string $projectId = 'test-project',
        string $email = 'svc@test-project.iam.gserviceaccount.com',
        bool $mangleNewlines = false,
    ): string {
        $key = self::rsa()['private'];

        return (string) json_encode([
            'type'           => 'service_account',
            'project_id'     => $projectId,
            'private_key_id' => 'key-1',
            'private_key'    => $mangleNewlines ? self::manglePem($key) : $key,
            'client_email'   => $email,
            'client_id'      => '1234567890',
        ]);
    }

    private static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
