<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Verification;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\API\Contracts\TokenVerifierContract;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\Project;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Domain\ValueObjects\VerifiedToken;
use Plugins\FirebaseCore\Infrastructure\Jwt\JwtDecoder;
use Plugins\FirebaseCore\Infrastructure\Jwt\PublicKeys;

/**
 * Verifies the three token types Firebase mints for clients.
 *
 * Each method pins its own key set, issuer and audience; see
 * {@see TokenVerifierContract} for why they are not one method with a parameter.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * VERIFICATION IS OFFLINE, AND THAT IS BOTH THE POINT AND THE LIMIT
 * ────────────────────────────────────────────────────────────────────────────
 * No network call is made per token: the signature is checked against a cached
 * key set. That is what makes it viable in a security layer that runs before
 * any module loads — a round trip per request would be unusable there.
 *
 * The limit follows from the same fact. An offline check cannot know that the
 * user was deleted, disabled, or signed out everywhere thirty seconds ago. A
 * Firebase ID token stays verifiable for its full hour regardless. Anything
 * that must react faster than an hour needs the user record, and
 * {@see VerifiedToken::wasRevokedBy()} is the comparison once it has it.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * AN EMULATOR MINTS UNSIGNED TOKENS
 * ────────────────────────────────────────────────────────────────────────────
 * The Auth emulator issues tokens with `alg: none` and an empty signature. This
 * verifier does NOT accept them, in any configuration, and that is deliberate:
 * an "accept unsigned tokens when the emulator variable is set" branch is one
 * stray environment variable away from accepting forged tokens in production.
 *
 * The consequence, stated plainly because the earlier wording here pointed at a
 * mechanism that does not exist: FIREBASE_AUTH_EMULATOR_HOST is honoured by
 * endpoint(), by describe() and by the production guard, but NO plugin in this
 * set can sign a user in against the Auth emulator. hkm-plugin-auth's
 * FirebaseAuthLayer verifies through this class and therefore refuses every
 * emulator token. A project that needs that path has to bind its own
 * TokenVerifierContract — Provider::register() honours an existing binding
 * precisely so a test harness can — and it owns the consequences of whatever it
 * accepts. There is no flag here that will do it, by design.
 */
final class FirebaseTokenVerifier implements TokenVerifierContract
{
    private const ID_TOKEN_ISSUER_PREFIX      = 'https://securetoken.google.com/';
    private const SESSION_COOKIE_ISSUER_PREFIX = 'https://session.firebase.google.com/';
    private const APP_CHECK_ISSUER_PREFIX     = 'https://firebaseappcheck.googleapis.com/';

    /** The replay-protection endpoint is v1beta at time of writing. */
    private const APP_CHECK_VERIFY_HOST = 'https://firebaseappcheck.googleapis.com';

    public function __construct(
        private readonly Project $project,
        private readonly PublicKeys $keys,
        private readonly FirebaseTransportContract $transport,
        private readonly ?ClockPort $clock = null,
        private readonly int $leeway = JwtDecoder::DEFAULT_LEEWAY,
    ) {}

    public function verifyIdToken(string $token, ?string $expectedTenantId = null): VerifiedToken
    {
        $verified = JwtDecoder::verify(
            token:            $this->strip($token),
            keys:             $this->keys->fetch(PublicKeys::ID_TOKEN_URL),
            expectedIssuer:   self::ID_TOKEN_ISSUER_PREFIX . $this->project->id,
            expectedAudience: [$this->project->id],
            now:              $this->now(),
            operation:        'token.id',
            requireSubject:   true,
            // An ID token always carries auth_time, and requiring it means a
            // revocation check is always possible later. A token without it is
            // not an ID token.
            requireAuthTime:  true,
            leeway:           $this->leeway,
        );

        $this->checkTenant($verified, $expectedTenantId, 'token.id');

        return $verified;
    }

    public function verifySessionCookie(string $cookie, ?string $expectedTenantId = null): VerifiedToken
    {
        $verified = JwtDecoder::verify(
            token:            $this->strip($cookie),
            keys:             $this->keys->fetch(PublicKeys::SESSION_COOKIE_URL),
            expectedIssuer:   self::SESSION_COOKIE_ISSUER_PREFIX . $this->project->id,
            expectedAudience: [$this->project->id],
            now:              $this->now(),
            operation:        'token.session',
            requireSubject:   true,
            requireAuthTime:  true,
            leeway:           $this->leeway,
        );

        $this->checkTenant($verified, $expectedTenantId, 'token.session');

        return $verified;
    }

    public function verifyAppCheckToken(string $token, bool $consumeReplayProtection = false): VerifiedToken
    {
        // Throws a CredentialException naming FIREBASE_PROJECT_NUMBER when it is
        // absent, rather than comparing against an empty audience — which would
        // accept a token minted for any project.
        $number = $this->project->requireNumber('token.appcheck');

        // Stripped ONCE, up front, because the stripped value has to reach both
        // the offline verify AND the consume call below. Stripping only at the
        // verify meant a `Bearer `-prefixed token passed verification and was
        // then sent to Google verbatim as the app_check_token, which the API
        // rejects — surfacing as a 503 "verification could not run" for a token
        // that was in fact perfectly valid.
        $token = $this->strip($token);

        $verified = JwtDecoder::verify(
            token:            $token,
            keys:             $this->keys->fetch(PublicKeys::APP_CHECK_URL),
            expectedIssuer:   self::APP_CHECK_ISSUER_PREFIX . $number,
            // The audience is a LIST of resource names on an App Check token,
            // and membership is the test. `projects/<number>`, never the id.
            expectedAudience: ['projects/' . $number],
            now:              $this->now(),
            operation:        'token.appcheck',
            // `sub` is the Firebase app id, not a user.
            requireSubject:   true,
            // App Check tokens carry no auth_time: they attest the client
            // binary, not a user session. Requiring it would reject every one.
            requireAuthTime:  false,
            leeway:           $this->leeway,
        );

        if ($consumeReplayProtection) {
            $this->consume($token, $number);
        }

        return $verified;
    }

    /**
     * Spend an App Check token so it cannot be presented again.
     *
     * Makes the token single-use. Only for endpoints that genuinely need it —
     * it is a network call per request, and the token is consumed whether or not
     * the rest of the request succeeds, so a client retrying a failed request
     * must obtain a new one.
     *
     * NOT VERIFIED: this endpoint has never been called from this code, and it
     * is a v1beta path — Google may move it. A failure is reported rather than
     * swallowed, because silently not consuming a token leaves the caller
     * believing replay protection is in force when it is not.
     *
     * @throws TokenException
     * @throws ApiException
     */
    private function consume(string $token, string $projectNumber): void
    {
        $body = $this->transport->json(
            'POST',
            \sprintf('%s/v1beta/projects/%s:verifyAppCheckToken', self::APP_CHECK_VERIFY_HOST, $projectNumber),
            Scope::set(Scope::Firebase),
            ['app_check_token' => $token],
            // retries: 0 — consuming a token is NOT idempotent. With a retry, a
            // first call that succeeded but whose response was lost gets sent
            // again, and the second answer is `alreadyConsumed: true` — so the
            // retry refuses a request the server had already accepted. A lost
            // response must surface to the caller, who retries with a FRESH
            // token; it must never be re-sent with the spent one.
            retries: 0,
        );

        if (($body['alreadyConsumed'] ?? false) === true) {
            throw TokenException::rejected(
                'This App Check token has already been used. With replay protection on, a token '
                . 'is single-use — a client retrying a request must obtain a fresh one.',
                'token.appcheck.replay',
            );
        }
    }

    /**
     * @throws TokenException
     */
    private function checkTenant(VerifiedToken $verified, ?string $expected, string $operation): void
    {
        // Null means "the project's default user pool", and a token carrying a
        // tenant claim is NOT from it. Accepting one here would let a user of
        // any tenant in through an endpoint built for the default pool.
        if ($expected === null) {
            if ($verified->tenantId !== null) {
                throw TokenException::rejected(\sprintf(
                    'The token was minted for Identity Platform tenant "%s", and this verifier '
                    . 'expects the project\'s default user pool.',
                    $verified->tenantId,
                ), $operation, ['tenant' => $verified->tenantId]);
            }

            return;
        }

        if ($verified->tenantId === null || !hash_equals($expected, $verified->tenantId)) {
            throw TokenException::rejected(\sprintf(
                'The token belongs to tenant "%s"; this verifier expects "%s".',
                $verified->tenantId ?? '(the default user pool)',
                $expected,
            ), $operation, ['tenant' => $verified->tenantId, 'expected' => $expected]);
        }
    }

    /**
     * Drop a `Bearer ` prefix if the caller left one on.
     *
     * Accepted rather than refused because passing the raw header value is the
     * overwhelmingly common mistake and the resulting error — "a JWT has three
     * dot-separated parts; this has 1" — sends people looking at the token
     * rather than at their own call.
     */
    private function strip(string $token): string
    {
        $token = trim($token);

        if (stripos($token, 'bearer ') === 0) {
            return trim(substr($token, 7));
        }

        return $token;
    }

    private function now(): int
    {
        return $this->clock?->timestamp() ?? time();
    }
}
