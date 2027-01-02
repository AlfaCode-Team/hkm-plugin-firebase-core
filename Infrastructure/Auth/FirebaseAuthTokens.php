<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Auth;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use Plugins\FirebaseCore\API\Contracts\AuthTokenContract;
use Plugins\FirebaseCore\API\Contracts\FirebaseAppContract;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\EmulatorTarget;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;

/**
 * Custom tokens by signature; session cookies by round trip.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * TWO OPERATIONS, TWO COMPLETELY DIFFERENT MECHANISMS
 * ────────────────────────────────────────────────────────────────────────────
 * A custom token is made here, offline, by signing a claim set as the service
 * account. Nothing is contacted and nothing can fail but the signature.
 *
 * A session cookie is made by GOOGLE. We send an ID token and get a cookie
 * back, which means it can fail for every reason a network call can, plus one
 * that reads like a bug and is not: Google refuses an ID token that is not from
 * a recent sign-in. The two share this class because callers think of them
 * together, not because they resemble each other.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * BUILT FROM THE APP'S PUBLISHED SURFACE ONLY
 * ────────────────────────────────────────────────────────────────────────────
 * `project()`, `signer()`, `transport()` and `endpoint()` are all on
 * `FirebaseAppContract` already, so this adds nothing to that interface and a
 * project binding its own app implementation keeps working.
 */
final readonly class FirebaseAuthTokens implements AuthTokenContract
{
    /**
     * The audience Google requires on a custom token. It is a Google-internal
     * service name rather than a URL that resolves, and it is NOT the project
     * — a custom token minted with the project as `aud` is refused at exchange
     * with a message that does not say why.
     */
    private const CUSTOM_TOKEN_AUDIENCE =
        'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkitService';

    private const IDENTITY_TOOLKIT_HOST = 'identitytoolkit.googleapis.com';

    /**
     * Claim names Firebase owns inside the nested `claims` object.
     *
     * These are copied into the user's ID token, where they would collide with
     * the claims Firebase sets itself. Google rejects the token at exchange
     * rather than at mint, so the failure lands on the client, hours from here,
     * with no mention of the claim that caused it. Refused up front instead.
     *
     * @var list<string>
     */
    private const RESERVED_CLAIMS = [
        'acr', 'amr', 'at_hash', 'aud', 'auth_time', 'azp', 'cnf', 'c_hash',
        'exp', 'firebase', 'iat', 'iss', 'jti', 'nbf', 'nonce', 'sub',
    ];

    /** Google's own limit on a uid, and it is bytes rather than characters. */
    private const MAX_UID_BYTES = 128;

    public function __construct(
        private FirebaseAppContract $app,
        private ?ClockPort $clock = null,
    ) {}

    public function createCustomToken(
        string $uid,
        array $claims = [],
        int $ttl = self::MAX_CUSTOM_TOKEN_TTL,
    ): string {
        $this->guardUid($uid);
        $this->guardClaims($claims);

        if ($ttl < 1 || $ttl > self::MAX_CUSTOM_TOKEN_TTL) {
            throw TokenException::notMinted(\sprintf(
                'A custom token may live between 1 and %d seconds; %d was asked for. Google '
                . 'refuses a longer one at exchange, not at mint, so the failure would surface '
                . 'on the client.',
                self::MAX_CUSTOM_TOKEN_TTL,
                $ttl,
            ), 'token.custom', ['ttl' => $ttl]);
        }

        $now   = $this->now();
        $email = $this->app->signer()->signingEmail();

        $payload = [
            'iss' => $email,
            'sub' => $email,
            'aud' => self::CUSTOM_TOKEN_AUDIENCE,
            'iat' => $now,
            'exp' => $now + $ttl,
            'uid' => $uid,
        ];

        if ($claims !== []) {
            // NESTED, not merged. Firebase reads developer claims from this
            // object; written at the top level they are dropped in silence and
            // the symptom is a security rule that never matches.
            $payload['claims'] = $claims;
        }

        $tenantId = $this->app->project()->tenantId;

        if ($tenantId !== null) {
            // Without this the token is minted against the project's default
            // tenant, so a multi-tenant deployment signs every user into the
            // wrong one — and it succeeds, which is why it is worth stating.
            $payload['tenant_id'] = $tenantId;
        }

        return $this->app->signer()->mintJwt($payload);
    }

    public function createSessionCookie(string $idToken, int $ttl): string
    {
        if ($ttl < self::MIN_SESSION_COOKIE_TTL || $ttl > self::MAX_SESSION_COOKIE_TTL) {
            throw TokenException::notMinted(\sprintf(
                'A session cookie may live between %d seconds (5 minutes) and %d (14 days); %d '
                . 'was asked for. These are Google\'s limits, not ours.',
                self::MIN_SESSION_COOKIE_TTL,
                self::MAX_SESSION_COOKIE_TTL,
                $ttl,
            ), 'token.session.create', ['ttl' => $ttl]);
        }

        $idToken = trim($idToken);

        if ($idToken === '') {
            throw TokenException::notMinted(
                'No ID token was given. A session cookie is minted FROM a current ID token; '
                . 'there is nothing to exchange without one.',
                'token.session.create',
            );
        }

        $body = $this->app->transport()->json(
            'POST',
            $this->app->endpoint(self::IDENTITY_TOOLKIT_HOST, EmulatorTarget::Auth)
                . '/v1/' . $this->resource() . ':createSessionCookie',
            Scope::set(Scope::IdentityToolkit),
            [
                'idToken' => $idToken,
                // A STRING of seconds. The REST API declares this as a Duration
                // and rejects a JSON number with an error that names neither
                // the field nor the type.
                'validDuration' => (string) $ttl,
            ],
            retries: 0,
        );

        $cookie = $body['sessionCookie'] ?? null;

        if (!\is_string($cookie) || $cookie === '') {
            throw TokenException::notMinted(
                'Google answered the createSessionCookie call without a sessionCookie in the '
                . 'body. Nothing can be done with that answer, and treating it as success would '
                . 'set an empty cookie and sign the user out on their next request.',
                'token.session.create',
                ['keys' => array_keys($body)],
            );
        }

        return $cookie;
    }

    /**
     * `projects/<id>`, or `projects/<id>/tenants/<tenant>` when tenant-aware.
     *
     * Project::resource() deliberately does not carry the tenant — most
     * endpoints do not take one — so the tenant segment is added here, where
     * the endpoint that needs it lives.
     */
    private function resource(): string
    {
        $project  = $this->app->project();
        $resource = $project->resource();

        return $project->tenantId === null
            ? $resource
            : $resource . '/tenants/' . $project->tenantId;
    }

    private function guardUid(string $uid): void
    {
        if ($uid === '') {
            throw TokenException::notMinted(
                'A custom token needs a uid. An empty one is accepted by the signature and '
                . 'refused at exchange, so it fails on the client rather than here.',
                'token.custom',
            );
        }

        if (\strlen($uid) > self::MAX_UID_BYTES) {
            throw TokenException::notMinted(\sprintf(
                'The uid is %d bytes; Google allows at most %d. The limit is on BYTES, so a uid '
                . 'of multi-byte characters hits it sooner than its character count suggests.',
                \strlen($uid),
                self::MAX_UID_BYTES,
            ), 'token.custom', ['bytes' => \strlen($uid)]);
        }
    }

    /** @param array<string, mixed> $claims */
    private function guardClaims(array $claims): void
    {
        $reserved = array_intersect(array_keys($claims), self::RESERVED_CLAIMS);

        if ($reserved !== []) {
            throw TokenException::notMinted(\sprintf(
                'These claims are reserved by Firebase and cannot be set as developer claims: '
                . '%s. They are copied into the user\'s ID token, where they would collide with '
                . 'the claims Firebase sets itself — Google refuses the token at EXCHANGE, so '
                . 'without this check the failure appears on the client with no mention of the '
                . 'claim that caused it.',
                implode(', ', $reserved),
            ), 'token.custom', ['reserved' => array_values($reserved)]);
        }

        // json_encode is what will serialise this, so what it cannot represent
        // cannot be a claim. Caught here rather than producing a token whose
        // claims silently became null.
        if (json_encode($claims) === false) {
            throw TokenException::notMinted(
                'The developer claims could not be encoded as JSON (' . json_last_error_msg()
                . '). A resource, a closure or invalid UTF-8 cannot travel in a token.',
                'token.custom',
            );
        }
    }

    private function now(): int
    {
        return $this->clock?->timestamp() ?? time();
    }
}
