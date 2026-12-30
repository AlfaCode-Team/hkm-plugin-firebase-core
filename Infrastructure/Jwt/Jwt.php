<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Jwt;

use Plugins\FirebaseCore\Domain\Exceptions\TokenException;

/**
 * base64url, and RS256 signing with a local PEM key.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * base64url IS NOT base64, AND THE DIFFERENCE IS SILENT
 * ────────────────────────────────────────────────────────────────────────────
 * JWT uses RFC 4648 §5: `+` becomes `-`, `/` becomes `_`, and the `=` padding is
 * stripped. Plain `base64_encode` produces a token Google rejects with
 * `invalid_request`, and only for *some* payloads — the ones whose base64
 * happens to contain a `+` or a `/`. So the bug appears intermittently, looks
 * like a clock problem, and reproduces on roughly one claim set in four.
 *
 * Decoding has the mirror hazard: `base64_decode` is lenient by default and
 * silently accepts a string containing characters outside the alphabet,
 * returning bytes decoded from whatever it could use. {@see self::decode()}
 * passes `strict: true` and refuses instead, because a token body that is not
 * valid base64url is a malformed token, not one to guess at.
 */
final class Jwt
{
    private function __construct() {}

    /**
     * Sign a claim set with a local PEM private key.
     *
     * @param array<string, mixed> $claims
     * @param string               $privateKey a PEM `-----BEGIN PRIVATE KEY-----` block
     * @param ?string              $keyId      the `kid` header, when known
     *
     * @throws TokenException
     */
    public static function rs256(array $claims, string $privateKey, ?string $keyId = null): string
    {
        $signingInput = self::signingInput($claims, $keyId);

        $key = openssl_pkey_get_private($privateKey);

        if ($key === false) {
            throw TokenException::notMinted(
                'The service-account private key was refused by openssl. It must be a PEM '
                . 'beginning "-----BEGIN PRIVATE KEY-----". The usual cause is a .env value whose '
                . '\\n escapes were never turned into real newlines — openssl\'s own error ('
                . self::opensslErrors() . ') does not mention newlines.',
                'jwt.sign',
            );
        }

        $signature = '';

        if (openssl_sign($signingInput, $signature, $key, OPENSSL_ALGO_SHA256) === false) {
            throw TokenException::notMinted(
                'openssl_sign failed over the assertion: ' . self::opensslErrors(),
                'jwt.sign',
            );
        }

        return $signingInput . '.' . self::encode($signature);
    }

    /**
     * The `header.payload` string that gets signed.
     *
     * Exposed because the IAM `signBlob` path signs exactly this and then
     * appends the signature it is given — the same assembly, a different
     * signer, and assembling it twice is how the two paths drift.
     *
     * @param array<string, mixed> $claims
     *
     * @throws TokenException
     */
    public static function signingInput(array $claims, ?string $keyId = null): string
    {
        $header = ['alg' => 'RS256', 'typ' => 'JWT'];

        // `kid` is omitted rather than nulled when unknown. A JWT header with
        // "kid": null is not the same as one without the member, and Google's
        // parsers treat the former as a malformed key hint.
        if ($keyId !== null && $keyId !== '') {
            $header['kid'] = $keyId;
        }

        return self::encode(self::json($header, 'header'))
            . '.'
            . self::encode(self::json($claims, 'claims'));
    }

    /** base64url-encode, per RFC 4648 §5: no padding, URL-safe alphabet. */
    public static function encode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * base64url-decode, strictly.
     *
     * @throws TokenException when the input is not valid base64url
     */
    public static function decode(string $data, string $what = 'token segment'): string
    {
        // The padding has to go back on before decoding: base64_decode in
        // strict mode rejects a string whose length is not a multiple of four.
        $padded = strtr($data, '-_', '+/');
        $remainder = \strlen($padded) % 4;

        if ($remainder !== 0) {
            $padded .= str_repeat('=', 4 - $remainder);
        }

        $decoded = base64_decode($padded, true);

        if ($decoded === false) {
            throw TokenException::rejected(
                \sprintf('The %s is not valid base64url.', $what),
                'jwt.decode',
            );
        }

        return $decoded;
    }

    /**
     * @param array<string, mixed> $value
     *
     * @throws TokenException
     */
    private static function json(array $value, string $what): string
    {
        try {
            // JSON_UNESCAPED_SLASHES matters: a claim holding a URL — and `iss`,
            // `aud` and `sub` routinely do — otherwise encodes as `https:\/\/`.
            // That is valid JSON and a valid token, but it changes the bytes
            // that get signed versus what a reader reconstructs, and makes two
            // tokens for identical claims differ. Google accepts both; a test
            // comparing against a fixture does not.
            return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (\JsonException $e) {
            throw TokenException::notMinted(
                \sprintf('The JWT %s could not be encoded as JSON: %s', $what, $e->getMessage()),
                'jwt.sign',
                previous: $e,
            );
        }
    }

    /**
     * Drain openssl's error queue into one string.
     *
     * It must be drained whether or not it is reported: openssl keeps a
     * per-process queue, so an error left in it surfaces attached to the next
     * unrelated openssl call, which is a genuinely baffling way to debug.
     */
    private static function opensslErrors(): string
    {
        $errors = [];

        while (($error = openssl_error_string()) !== false) {
            $errors[] = $error;
        }

        return $errors === [] ? 'no openssl error reported' : implode('; ', $errors);
    }
}
