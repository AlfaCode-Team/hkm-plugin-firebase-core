<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Domain\ValueObjects;

/**
 * The claims of a token whose signature and claim set have both been checked.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THIS TYPE ONLY EXISTS FOR TOKENS THAT PASSED
 * ────────────────────────────────────────────────────────────────────────────
 * There is no `isValid()` on it, and that is deliberate. A verifier either
 * returns one of these or throws; a boolean on the result is a thing callers
 * forget to read, and a token object that can be invalid will eventually be
 * trusted by a code path that did not check. Holding an instance IS the proof.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT THE CALLER STILL HAS TO DO
 * ────────────────────────────────────────────────────────────────────────────
 * A verified token proves Firebase minted it for this project and it has not
 * expired. It does NOT prove the user still exists, is not disabled, or has not
 * had their tokens revoked — a Firebase ID token is valid for an hour and is not
 * checked against the user record when verified offline. For the revocation
 * question, {@see $authTime} is compared against the user's `validSince`, which
 * requires a lookup the Auth plugin owns.
 *
 * `tenantId` here is the `firebase.tenant` claim. Per the kernel's own rule it
 * is a HINT: it proves the token was minted against that tenant's user pool,
 * not that the seat still exists. Authorization re-checks against the store.
 */
final readonly class VerifiedToken
{
    /**
     * @param string               $subject      the `sub` claim: the Firebase uid, or an app id
     *                                           for an App Check token
     * @param string               $audience     the `aud` claim, already checked
     * @param string               $issuer       the `iss` claim, already checked
     * @param int                  $issuedAt     `iat`, unix seconds
     * @param int                  $expiresAt    `exp`, unix seconds
     * @param ?int                 $authTime     `auth_time` — when the user actually
     *                                           authenticated, absent on App Check tokens
     * @param ?string              $tenantId     the `firebase.tenant` claim, if any
     * @param ?string              $signInProvider `firebase.sign_in_provider`: password,
     *                                           google.com, phone, anonymous, custom
     * @param array<string, mixed> $claims       every claim, including custom ones
     */
    public function __construct(
        public string $subject,
        public string $audience,
        public string $issuer,
        public int $issuedAt,
        public int $expiresAt,
        public ?int $authTime = null,
        public ?string $tenantId = null,
        public ?string $signInProvider = null,
        public array $claims = [],
    ) {}

    /**
     * Build from a claim set that has already been verified.
     *
     * Reads the nested `firebase` claim defensively: it is absent on an App
     * Check token and on a custom token, and a verifier for those must not have
     * to pre-shape the array.
     *
     * @param array<string, mixed> $claims
     */
    public static function fromClaims(array $claims): self
    {
        /** @var mixed $firebase */
        $firebase = $claims['firebase'] ?? [];
        $firebase = \is_array($firebase) ? $firebase : [];

        $tenant = isset($firebase['tenant']) ? (string) $firebase['tenant'] : null;
        $signIn = isset($firebase['sign_in_provider']) ? (string) $firebase['sign_in_provider'] : null;

        /** @var mixed $aud */
        $aud = $claims['aud'] ?? '';

        return new self(
            subject:        (string) ($claims['sub'] ?? ''),
            // An App Check token's `aud` is a LIST of resource names, where an
            // ID token's is a single string. Both are normalised to a string
            // here; the verifier that cares has already checked membership.
            audience:       \is_array($aud) ? implode(',', array_map(strval(...), $aud)) : (string) $aud,
            issuer:         (string) ($claims['iss'] ?? ''),
            issuedAt:       (int) ($claims['iat'] ?? 0),
            expiresAt:      (int) ($claims['exp'] ?? 0),
            authTime:       isset($claims['auth_time']) ? (int) $claims['auth_time'] : null,
            tenantId:       $tenant === '' ? null : $tenant,
            signInProvider: $signIn === '' ? null : $signIn,
            claims:         $claims,
        );
    }

    /** The Firebase uid. Identical to {@see $subject}; named for the caller. */
    public function uid(): string
    {
        return $this->subject;
    }

    /**
     * A claim by name, including a custom claim set through the Auth admin API.
     *
     * Dotted paths are NOT supported, because a Firebase custom claim name may
     * itself contain a dot and resolving one would be ambiguous.
     */
    public function claim(string $name): mixed
    {
        return $this->claims[$name] ?? null;
    }

    /** Seconds until expiry, floored at zero. */
    public function expiresIn(int $now): int
    {
        return max(0, $this->expiresAt - $now);
    }

    /**
     * Whether the user authenticated before a revocation cut-off.
     *
     * The Auth plugin holds `validSince` per user; this is the comparison it
     * makes. A token with no `auth_time` cannot answer the question and is
     * reported as revoked, because a token that cannot prove it is current is
     * not one to trust after a revocation.
     */
    public function wasRevokedBy(int $validSince): bool
    {
        return $this->authTime === null || $this->authTime < $validSince;
    }
}
