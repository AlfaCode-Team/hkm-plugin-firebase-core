<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\API\Contracts;

/**
 * Signs bytes as the project's service account.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY SIGNING IS A SEPARATE CONCERN FROM HOLDING A KEY
 * ────────────────────────────────────────────────────────────────────────────
 * Two things Firebase needs are *signatures*, not API calls: a custom token
 * (which a client exchanges for an ID token) and a signed Cloud Storage URL.
 * The obvious implementation signs with the service account's private key.
 *
 * That implementation does not work on Cloud Run, GKE with Workload Identity,
 * App Engine, or Cloud Functions — the modern way to run this, where there is
 * no key file at all and credentials come from the metadata server. A metadata
 * credential can mint access tokens but holds no private key, so there is
 * nothing to sign with.
 *
 * Google's answer is the IAM Credentials API: `signBlob` signs on the service
 * account's behalf, server-side. It costs a network round trip and needs the
 * `roles/iam.serviceAccountTokenCreator` role on the account *itself*, which is
 * a grant people forget — so the failure is reported with that role named.
 *
 * This contract hides which of the two is in play. `beste/firebase-php` does not:
 * it requires a private key for custom tokens and fails on a keyless runtime,
 * which is the single most common deployment surprise with that library.
 */
interface GoogleSignerContract
{
    /**
     * The service account these signatures are made as.
     *
     * This is the `iss` and `sub` of a custom token, and the account whose IAM
     * grants decide whether signing is permitted at all.
     */
    public function signingEmail(): string;

    /**
     * RSA-SHA256 over the given bytes.
     *
     * Returns the raw signature, not base64. Callers that need a JWT should use
     * {@see self::mintJwt()} rather than assembling one from this, so the
     * base64url encoding and the header are produced in one place.
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException signing failed or is not possible
     */
    public function sign(string $payload): string;

    /**
     * A complete signed JWT.
     *
     * The implementation adds `alg: RS256` and `typ: JWT`, and adds `kid` only
     * when the signing path knows the key id — a local key does, and `signBlob`
     * returns one, but the two are not interchangeable and neither is invented.
     *
     * The claim set is passed through untouched apart from that: a caller that
     * needs `iat`/`exp` must set them, because the correct lifetime differs per
     * token type (a custom token may live at most an hour; a signed URL's
     * expiry is in a query parameter, not a claim).
     *
     * @param array<string, mixed> $claims
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException
     */
    public function mintJwt(array $claims): string;

    /**
     * Whether signing happens locally or through a network call.
     *
     * Worth knowing before signing in a loop: the local path is microseconds
     * and the `signBlob` path is a round trip per signature, with a quota.
     */
    public function signsLocally(): bool;
}
