<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\API\Contracts;

/**
 * Mints the two credentials a server issues on a user's behalf.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY THESE TWO SIT TOGETHER, AND APART FROM VERIFICATION
 * ────────────────────────────────────────────────────────────────────────────
 * {@see TokenVerifierContract} answers "is this token, which someone handed me,
 * genuine?". This answers the opposite question: "produce a token that proves
 * this user is who I say they are." The direction of trust is reversed, and so
 * is the failure mode — a verifier that is too permissive lets an attacker in,
 * while a minter that is too permissive hands an attacker a credential. They
 * are deliberately not the same object.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * A SEPARATE CONTRACT, NOT METHODS ON FirebaseAppContract
 * ────────────────────────────────────────────────────────────────────────────
 * `Provider::register()` honours a project's own `FirebaseAppContract` binding
 * — for a test fake, or to hand every tenant a pre-resolved app. Adding methods
 * to that interface would break every such binding at the next composer update.
 * So this is its own contract, bound beside the app and built from the app's
 * EXISTING public surface (`project()`, `signer()`, `transport()`), which means
 * a project's own app implementation keeps working unchanged.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * NEITHER OF THESE IS AUTHORIZATION
 * ────────────────────────────────────────────────────────────────────────────
 * This contract does not ask who is calling it, and it must not: deciding that
 * a request may mint a credential for user X is the calling module's job, in
 * its service layer, against the store that owns memberships. A controller that
 * passes a user id straight from request input into `createCustomToken()` has
 * written an account-takeover endpoint, and nothing here can tell.
 */
interface AuthTokenContract
{
    /** Google's ceiling for a custom token's lifetime. */
    public const MAX_CUSTOM_TOKEN_TTL = 3600;

    /** Google's floor and ceiling for a session cookie's lifetime. */
    public const MIN_SESSION_COOKIE_TTL = 300;
    public const MAX_SESSION_COOKIE_TTL = 1209600;

    /**
     * A custom token: the thing a client exchanges for a real ID token.
     *
     * Signed as the service account, locally when there is a private key and
     * through IAM `signBlob` otherwise — so this works on Cloud Run and Cloud
     * Functions, where `beste/firebase-php` cannot mint custom tokens at all.
     *
     * DEVELOPER CLAIMS ARE NESTED, NOT MERGED. Firebase reads them from a
     * `claims` object inside the token; a claim written at the top level is
     * silently ignored, surfacing much later as a permission rule that never
     * matches. Pass them here and this puts them in the right place.
     *
     * Claims become part of the user's ID token and are visible to the client.
     * They are a channel for *authorization facts the client may read*, never
     * for secrets.
     *
     * @param string               $uid    1–128 characters; the user id in YOUR store
     * @param array<string, mixed> $claims developer claims, JSON-serialisable
     * @param int                  $ttl    seconds, at most {@see self::MAX_CUSTOM_TOKEN_TTL}
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException bad uid, reserved claim, bad ttl, or signing failed
     */
    public function createCustomToken(string $uid, array $claims = [], int $ttl = self::MAX_CUSTOM_TOKEN_TTL): string;

    /**
     * A session cookie, exchanged with Google for a freshly-minted ID token.
     *
     * The point of a session cookie is lifetime: an ID token lives an hour and
     * a cookie may live up to two weeks, so a server-rendered site can keep a
     * session without handing the browser a token it has to refresh. It is
     * verified with {@see TokenVerifierContract::verifySessionCookie()}, which
     * uses a DIFFERENT key set and a different issuer — the two are not
     * interchangeable.
     *
     * This one is a network call, not a signature: Google mints the cookie, so
     * it can only be done with an ID token Google still accepts. Google also
     * requires that ID token to come from a RECENT sign-in — roughly five
     * minutes — so this belongs immediately after sign-in, not in a refresh
     * path.
     *
     * @param string $idToken a current ID token for the user
     * @param int    $ttl     seconds, between {@see self::MIN_SESSION_COOKIE_TTL} and {@see self::MAX_SESSION_COOKIE_TTL}
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException bad ttl, or Google refused the ID token
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\ApiException   the call itself failed
     */
    public function createSessionCookie(string $idToken, int $ttl): string;
}
