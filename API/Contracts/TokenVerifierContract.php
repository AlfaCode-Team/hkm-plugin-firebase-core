<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\API\Contracts;

use Plugins\FirebaseCore\Domain\ValueObjects\VerifiedToken;

/**
 * Verifies tokens Firebase minted for a client.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THREE TOKEN TYPES, THREE KEY SOURCES, THREE ISSUERS — NOT INTERCHANGEABLE
 * ────────────────────────────────────────────────────────────────────────────
 * It is tempting to write one `verify()` and pass the expected issuer. That is
 * how a session cookie comes to be accepted where an ID token was meant, which
 * matters because the two have very different lifetimes: an ID token lasts an
 * hour, a session cookie up to two weeks. Accepting a cookie on an endpoint
 * designed around an hour of exposure silently widens the window by 336×.
 *
 * So each type is its own method, with its own key set and its own expected
 * `iss`, and there is no way to ask for "whichever".
 *
 *   ID token       keys: securetoken@system x509 certs
 *                  iss:  https://securetoken.google.com/<projectId>
 *                  aud:  <projectId>
 *
 *   Session cookie keys: identitytoolkit relyingparty publicKeys
 *                  iss:  https://session.firebase.google.com/<projectId>
 *                  aud:  <projectId>
 *
 *   App Check      keys: firebaseappcheck JWKS
 *                  iss:  https://firebaseappcheck.googleapis.com/<projectNUMBER>
 *                  aud:  contains projects/<projectNUMBER>
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT VERIFICATION DOES NOT TELL YOU
 * ────────────────────────────────────────────────────────────────────────────
 * That the signature is Firebase's and the claims fit this project. It does not
 * tell you the user still exists, is enabled, or has not been signed out
 * everywhere: all three need the user record, which is the Auth plugin's job.
 * {@see VerifiedToken::wasRevokedBy()} is the comparison, once that lookup has
 * happened.
 */
interface TokenVerifierContract
{
    /**
     * Verify a Firebase ID token.
     *
     * The token a client gets from `getIdToken()` and sends in an
     * `Authorization: Bearer` header. Valid for one hour.
     *
     * @param ?string $expectedTenantId when given, the token's `firebase.tenant`
     *                                  claim must match, and a token with no
     *                                  tenant is refused. Pass null to accept
     *                                  the project's default user pool.
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException rejected; `isCallerFault` is true
     */
    public function verifyIdToken(string $token, ?string $expectedTenantId = null): VerifiedToken;

    /**
     * Verify a Firebase session cookie.
     *
     * Minted server-side from an ID token, lives up to 14 days, and is the
     * right thing for a server-rendered site. Its issuer differs from an ID
     * token's and so does its key set.
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException
     */
    public function verifySessionCookie(string $cookie, ?string $expectedTenantId = null): VerifiedToken;

    /**
     * Verify an App Check token.
     *
     * Proves the request came from your own app binary on an unmodified device,
     * not that any user is signed in — it is an attestation of the *client*, and
     * carries no uid. `sub` is the Firebase app id.
     *
     * Needs the numeric project number; without it this throws a
     * `CredentialException` naming the variable rather than checking against an
     * empty audience.
     *
     * @param bool $consumeReplayProtection when true the token is spent through
     *             the App Check API so it cannot be presented twice. This is a
     *             network call and the token becomes single-use — only for
     *             endpoints that genuinely need it.
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\CredentialException project number not configured
     */
    public function verifyAppCheckToken(string $token, bool $consumeReplayProtection = false): VerifiedToken;
}
