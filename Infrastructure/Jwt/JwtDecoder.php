<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Jwt;

use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\VerifiedToken;

/**
 * Parses a JWT and verifies it against a key set and an expected claim set.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE ORDER OF CHECKS IS PART OF THE SECURITY, NOT A STYLE CHOICE
 * ────────────────────────────────────────────────────────────────────────────
 * The signature is verified BEFORE any claim is read for a decision. A verifier
 * that reads `iss` first to choose a key set, or trusts `exp` before checking
 * the signature, is deciding based on attacker-controlled bytes. Here the only
 * header member read before verification is `kid`, which selects a key from a
 * set Google published — an attacker choosing a `kid` can only choose which
 * genuine Google key fails to verify their forgery.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * `alg` IS NOT READ FROM THE TOKEN
 * ────────────────────────────────────────────────────────────────────────────
 * This is the classic JWT vulnerability and it is worth stating plainly: a
 * verifier that honours the token's own `alg` can be handed `alg: none` and
 * asked to verify nothing, or handed `alg: HS256` and tricked into using the
 * RSA *public* key — which is public — as an HMAC secret. Either forges any
 * claim set.
 *
 * RS256 is the only algorithm Firebase signs these with, so RS256 is hard-coded
 * and the token's `alg` is *compared* against it rather than obeyed. A token
 * claiming anything else is refused before a key is looked up.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * CLOCK LEEWAY
 * ────────────────────────────────────────────────────────────────────────────
 * `exp`, `iat` and `auth_time` are checked with a leeway, default 60 seconds.
 * Without it a server whose clock is a few seconds ahead rejects tokens that
 * were minted correctly — and the symptom is "login works for some users",
 * because it depends on how far into the token's lifetime they are. The leeway
 * is bounded: it is applied to the comparison, never added to a cached lifetime.
 */
final class JwtDecoder
{
    /** Seconds of clock skew tolerated on time-based claims. */
    public const DEFAULT_LEEWAY = 60;

    /**
     * Verify a token and return its claims.
     *
     * @param string                $token        the compact JWT
     * @param array<string, string> $keys         `kid` => PEM public key
     * @param string                $expectedIssuer exact match required
     * @param list<string>          $expectedAudience the token's `aud` must be, or
     *                                              (for a list-valued `aud`) contain,
     *                                              one of these
     * @param int                   $now          unix seconds
     * @param string                $operation    for the exception, e.g. 'token.id'
     * @param bool                  $requireSubject whether a non-empty `sub` is required
     * @param bool                  $requireAuthTime whether `auth_time` must be present
     *                                               and not in the future
     * @param int                   $leeway
     *
     * @throws TokenException every failure, with `isCallerFault` true
     */
    public static function verify(
        string $token,
        array $keys,
        string $expectedIssuer,
        array $expectedAudience,
        int $now,
        string $operation,
        bool $requireSubject = true,
        bool $requireAuthTime = false,
        int $leeway = self::DEFAULT_LEEWAY,
    ): VerifiedToken {
        [$header, $claims, $signingInput, $signature] = self::parse($token, $operation);

        // ── 1. Algorithm: compared, never obeyed ────────────────────────────
        $alg = (string) ($header['alg'] ?? '');

        if ($alg !== 'RS256') {
            // `alg: none` gets its own sentence because it has exactly one
            // cause in practice: the Auth emulator, which mints unsigned
            // tokens. Without it an operator reads a correct refusal as a bug
            // in this verifier and goes looking for a configuration switch that
            // does not and will not exist.
            $hint = $alg === 'none'
                ? ' An unsigned token is what the Firebase Auth emulator issues. This verifier '
                    . 'refuses them in every configuration — see the class docblock — so a project '
                    . 'cannot verify emulator-issued tokens through firebase.core.'
                : '';

            throw TokenException::rejected(\sprintf(
                'The token declares alg "%s"; Firebase signs these with RS256 only. A token '
                . 'declaring another algorithm is refused without being verified.%s',
                $alg === '' ? '(absent)' : $alg,
                $hint,
            ), $operation, ['alg' => $alg]);
        }

        // ── 2. Key selection by `kid` ───────────────────────────────────────
        $kid = (string) ($header['kid'] ?? '');

        if ($kid === '') {
            throw TokenException::rejected(
                'The token header carries no "kid", so there is no way to choose which of '
                . 'Google\'s signing keys to verify against.',
                $operation,
            );
        }

        if (!isset($keys[$kid])) {
            // Worth distinguishing from a bad signature: Google rotates these
            // keys, so an unknown kid on an otherwise valid token means the
            // cached key set is stale, not that the token is forged.
            throw TokenException::rejected(\sprintf(
                'The token was signed with key "%s", which is not in the key set Google is '
                . 'currently publishing (%s). Either the token is forged, or the cached key set '
                . 'is stale — Google rotates these roughly daily.',
                $kid,
                $keys === [] ? 'the set is empty' : 'known: ' . implode(', ', array_keys($keys)),
            ), $operation, ['kid' => $kid]);
        }

        // ── 3. Signature, before any claim is trusted ───────────────────────
        $result = openssl_verify($signingInput, $signature, $keys[$kid], OPENSSL_ALGO_SHA256);

        if ($result !== 1) {
            throw TokenException::rejected(
                $result === 0
                    ? 'The token signature does not match Google\'s published key for its "kid".'
                    : 'openssl could not check the token signature at all.',
                $operation,
                ['kid' => $kid],
            );
        }

        // ── 4. Claims. Everything below is now trustworthy. ─────────────────
        self::checkIssuer($claims, $expectedIssuer, $operation);
        self::checkAudience($claims, $expectedAudience, $operation);
        self::checkTimes($claims, $now, $leeway, $requireAuthTime, $operation);

        if ($requireSubject && trim((string) ($claims['sub'] ?? '')) === '') {
            throw TokenException::rejected(
                'The token has no "sub" claim, so it identifies nobody.',
                $operation,
            );
        }

        return VerifiedToken::fromClaims($claims);
    }

    /**
     * Split and decode, without verifying anything.
     *
     * @return array{0: array<string, mixed>, 1: array<string, mixed>, 2: string, 3: string}
     *
     * @throws TokenException
     */
    public static function parse(string $token, string $operation): array
    {
        $token = trim($token);

        if ($token === '') {
            throw TokenException::rejected('No token was presented.', $operation);
        }

        $parts = explode('.', $token);

        if (\count($parts) !== 3) {
            throw TokenException::rejected(\sprintf(
                'A JWT has three dot-separated parts; this has %d. The usual cause is the '
                . '"Bearer " prefix being left on, or a truncated cookie value.',
                \count($parts),
            ), $operation);
        }

        [$rawHeader, $rawClaims, $rawSignature] = $parts;

        $header = self::jsonObject(Jwt::decode($rawHeader, 'token header'), 'header', $operation);
        $claims = self::jsonObject(Jwt::decode($rawClaims, 'token payload'), 'payload', $operation);

        return [
            $header,
            $claims,
            $rawHeader . '.' . $rawClaims,
            Jwt::decode($rawSignature, 'token signature'),
        ];
    }

    /**
     * The claims of a token WITHOUT verifying it.
     *
     * Named so that no call site can pretend otherwise. There is exactly one
     * legitimate use: reading `firebase.tenant` or `aud` to decide which
     * project's key set to verify against, in a multi-project deployment. The
     * result must not reach an authorization decision — verify first.
     *
     * @return array<string, mixed>
     *
     * @throws TokenException
     */
    public static function unsafeClaimsWithoutVerification(string $token, string $operation): array
    {
        return self::parse($token, $operation)[1];
    }

    /** @param array<string, mixed> $claims */
    private static function checkIssuer(array $claims, string $expected, string $operation): void
    {
        $iss = (string) ($claims['iss'] ?? '');

        // hash_equals, not ===, because this compares a caller-supplied value
        // against a secret-adjacent expectation. The issuer is not itself a
        // secret, but keeping every token comparison constant-time means no
        // reviewer has to work out which ones are.
        if ($iss === '' || !hash_equals($expected, $iss)) {
            throw TokenException::rejected(\sprintf(
                'The token was issued by "%s"; this verifier only accepts "%s". A session cookie '
                . 'presented where an ID token was expected fails exactly here, and the two are '
                . 'not interchangeable: a cookie lives up to 14 days, an ID token one hour.',
                $iss === '' ? '(absent)' : $iss,
                $expected,
            ), $operation, ['iss' => $iss]);
        }
    }

    /**
     * @param array<string, mixed> $claims
     * @param list<string>         $expected
     */
    private static function checkAudience(array $claims, array $expected, string $operation): void
    {
        if ($expected === []) {
            throw TokenException::notMinted(
                'No expected audience was supplied to the verifier. Refusing rather than '
                . 'accepting any audience, which would accept a token minted for another project.',
                $operation,
            );
        }

        /** @var mixed $aud */
        $aud = $claims['aud'] ?? '';

        // An ID token's `aud` is a string; an App Check token's is a list. Both
        // shapes are handled, and membership is the test in either case.
        $presented = \is_array($aud)
            ? array_map(strval(...), array_values($aud))
            : [(string) $aud];

        foreach ($presented as $candidate) {
            foreach ($expected as $accept) {
                if ($candidate !== '' && hash_equals($accept, $candidate)) {
                    return;
                }
            }
        }

        throw TokenException::rejected(\sprintf(
            'The token\'s audience (%s) is not this project (%s). This is what a token minted '
            . 'for a different Firebase project looks like.',
            $presented === [''] ? '(absent)' : implode(', ', $presented),
            implode(', ', $expected),
        ), $operation, ['aud' => $presented]);
    }

    /** @param array<string, mixed> $claims */
    private static function checkTimes(
        array $claims,
        int $now,
        int $leeway,
        bool $requireAuthTime,
        string $operation,
    ): void {
        $exp = (int) ($claims['exp'] ?? 0);

        if ($exp === 0) {
            throw TokenException::rejected(
                'The token has no "exp" claim, so it never expires. Refused.',
                $operation,
            );
        }

        if ($now - $leeway >= $exp) {
            throw TokenException::rejected(\sprintf(
                'The token expired %d seconds ago.',
                $now - $exp,
            ), $operation, ['exp' => $exp, 'now' => $now]);
        }

        $iat = (int) ($claims['iat'] ?? 0);

        if ($iat === 0) {
            throw TokenException::rejected(
                'The token has no "iat" claim.',
                $operation,
            );
        }

        if ($iat - $leeway > $now) {
            throw TokenException::rejected(\sprintf(
                'The token says it was issued %d seconds in the future. Either it is forged, or '
                . 'this server\'s clock is behind — check NTP before assuming the former.',
                $iat - $now,
            ), $operation, ['iat' => $iat, 'now' => $now]);
        }

        if (!$requireAuthTime) {
            return;
        }

        if (!isset($claims['auth_time'])) {
            throw TokenException::rejected(
                'The token has no "auth_time" claim, so there is no way to tell whether the user '
                . 'authenticated before or after a revocation. Refused, because a token that '
                . 'cannot answer that question cannot be checked against one.',
                $operation,
            );
        }

        $authTime = (int) $claims['auth_time'];

        if ($authTime - $leeway > $now) {
            throw TokenException::rejected(
                'The token says the user authenticated in the future.',
                $operation,
                ['auth_time' => $authTime, 'now' => $now],
            );
        }
    }

    /**
     * @return array<string, mixed>
     *
     * @throws TokenException
     */
    private static function jsonObject(string $json, string $what, string $operation): array
    {
        /** @var mixed $decoded */
        $decoded = json_decode($json, true);

        if (!\is_array($decoded)) {
            throw TokenException::rejected(
                \sprintf('The token %s is not a JSON object.', $what),
                $operation,
            );
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }
}
