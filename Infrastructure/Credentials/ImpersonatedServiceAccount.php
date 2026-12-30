<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Credentials;

use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\GrantedToken;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;

/**
 * Act as another service account, without holding its key.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY THIS EXISTS AT ALL
 * ────────────────────────────────────────────────────────────────────────────
 * It is how an operator runs a production task without production keys ever
 * existing on their machine: their own `gcloud` login is granted
 * `roles/iam.serviceAccountTokenCreator` on the production account, and the IAM
 * Credentials API mints a short-lived token *as* that account on demand. The
 * grant is auditable and revocable; a key file is neither.
 *
 * It is also how one Google Cloud service reaches another with a narrower
 * identity than the runtime's own.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * TWO CREDENTIALS ARE IN PLAY AND THE FAILURE NAMES THE WRONG ONE
 * ────────────────────────────────────────────────────────────────────────────
 * The *source* credential authenticates the call to IAM. The *target* account
 * is who the resulting token acts as. A 403 here nearly always means the source
 * lacks `roles/iam.serviceAccountTokenCreator` ON THE TARGET — a grant made on
 * the service account resource itself, not on the project — and Google's own
 * message says only "Permission iam.serviceAccounts.getAccessToken denied",
 * which does not say which principal is missing it or where to grant it. So the
 * message here says both.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE RESPONSE SHAPE IS NOT THE OAUTH2 ONE
 * ────────────────────────────────────────────────────────────────────────────
 * `generateAccessToken` answers `{"accessToken": …, "expireTime": "…Z"}` —
 * camelCase, and an RFC 3339 *absolute* timestamp. Every other token endpoint
 * here answers `{"access_token": …, "expires_in": 3599}` — snake_case and a
 * relative lifetime. A reader written for one silently produces a token that
 * is empty, or one that expires in 1970.
 *
 * NOT VERIFIED: no token has been minted through this path.
 */
final class ImpersonatedServiceAccount implements CredentialSource
{
    private const IAM_HOST = 'https://iamcredentials.googleapis.com';

    /** Google's ceiling without an org policy raising it. */
    private const MAX_LIFETIME = 3600;

    /**
     * @param CredentialSource $source    authenticates the call to IAM
     * @param string           $principal the target service-account email
     * @param list<string>     $delegates intermediate accounts in a chain, each of
     *                                    which must be able to impersonate the next
     */
    public function __construct(
        private readonly CredentialSource $source,
        private readonly string $principal,
        private readonly FirebaseTransportContract $transport,
        private readonly array $delegates = [],
        private readonly int $lifetime = self::MAX_LIFETIME,
    ) {}

    /**
     * @param array<mixed> $decoded an `impersonated_service_account` ADC file
     *
     * @throws CredentialException
     */
    public static function fromArray(
        array $decoded,
        FirebaseTransportContract $transport,
        CredentialResolver $resolver,
    ): self {
        // The file identifies the target by its full generateAccessToken URL
        // rather than by email, e.g.
        // https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/x@y.iam.gserviceaccount.com:generateAccessToken
        $url = (string) ($decoded['service_account_impersonation_url'] ?? '');

        $principal = self::principalFromUrl($url);

        /** @var mixed $sourceSpec */
        $sourceSpec = $decoded['source_credentials'] ?? null;

        if (!\is_array($sourceSpec)) {
            throw new CredentialException(
                'An "impersonated_service_account" credential needs a source_credentials object: '
                . 'the identity that is permitted to impersonate the target.',
                'credential.parse',
            );
        }

        /** @var array<mixed> $sourceSpec */
        $delegates = $decoded['delegates'] ?? [];

        return new self(
            $resolver->fromArray($sourceSpec),
            $principal,
            $transport,
            \is_array($delegates) ? array_map(strval(...), array_values($delegates)) : [],
        );
    }

    public function type(): string
    {
        return 'impersonated_service_account';
    }

    /**
     * The source's project, which is usually NOT the target's.
     *
     * Impersonating across projects is the common case, so this value is a poor
     * guess and an explicit FIREBASE_PROJECT_ID should be preferred. It is
     * returned rather than '' only because having a fallback beats having none.
     */
    public function projectId(): string
    {
        return $this->source->projectId();
    }

    public function signingEmail(): string
    {
        // The TARGET. Signing through `signBlob` acts as the impersonated
        // account, which is the whole point, and a custom token minted here
        // must claim that account as its issuer.
        return $this->principal;
    }

    public function privateKey(): ?string
    {
        // Never local: the target's key is precisely what this avoids holding.
        return null;
    }

    public function privateKeyId(): ?string
    {
        return null;
    }

    /**
     * @param list<string> $scopes
     *
     * @throws TokenException
     * @throws ApiException
     */
    public function mint(array $scopes, int $now): GrantedToken
    {
        if ($scopes === []) {
            throw TokenException::notMinted(
                'Refusing to mint an impersonated token with no scopes.',
                'token.impersonate',
            );
        }

        // The source authenticates with cloud-platform: the IAM Credentials API
        // accepts no narrower scope, which is why Scope::CloudPlatform exists
        // and is documented as being for this and nothing else.
        $sourceToken = $this->source->mint(Scope::set(Scope::CloudPlatform), $now);

        $url = \sprintf(
            '%s/v1/projects/-/serviceAccounts/%s:generateAccessToken',
            self::IAM_HOST,
            self::pathSafeEmail($this->principal),
        );

        $body = [
            // A LIST here, where the OAuth2 endpoint takes a space-delimited
            // string. Passing the delimited string yields a token scoped to one
            // scope whose name is the whole set, which Google accepts.
            'scope'    => array_values($scopes),
            'lifetime' => min($this->lifetime, self::MAX_LIFETIME) . 's',
        ];

        if ($this->delegates !== []) {
            $body['delegates'] = array_map(
                static fn(string $d): string => 'projects/-/serviceAccounts/' . $d,
                $this->delegates,
            );
        }

        $response = $this->transport->public('POST', $url, [
            'json'    => $body,
            'headers' => ['Authorization' => $sourceToken->header()],
        ], retries: 2);

        if (!$response->ok()) {
            throw ApiException::fromBody(
                $response->status(),
                $response->body(),
                'token.impersonate',
                [
                    'principal' => $this->principal,
                    'source'    => $this->source->describe(),
                    'hint'      => \sprintf(
                        'A 403 here means %s lacks roles/iam.serviceAccountTokenCreator ON the '
                        . 'service account %s. That grant is made on the service-account resource '
                        . 'itself (IAM & Admin → Service Accounts → the account → Permissions), '
                        . 'not on the project.',
                        $this->source->describe(),
                        $this->principal,
                    ),
                ],
            );
        }

        return $this->readToken($response->body(), $now, $scopes);
    }

    public function describe(): string
    {
        return \sprintf(
            'impersonating %s via %s',
            $this->principal,
            $this->source->describe(),
        );
    }

    /**
     * @param list<string> $scopes
     *
     * @throws TokenException
     */
    private function readToken(string $body, int $now, array $scopes): GrantedToken
    {
        /** @var mixed $decoded */
        $decoded = json_decode($body, true);

        if (!\is_array($decoded) || !isset($decoded['accessToken'])) {
            throw TokenException::notMinted(
                'The IAM Credentials API answered 200 with no accessToken. Note the camelCase: '
                . 'this endpoint does not use the OAuth2 access_token/expires_in shape.',
                'token.impersonate',
            );
        }

        $expireTime = (string) ($decoded['expireTime'] ?? '');
        $expiresAt  = self::parseRfc3339($expireTime);

        if ($expiresAt === null) {
            // Rather than treat an unparsable expiry as eternal, fall back to
            // the lifetime that was requested. Google grants at most what was
            // asked for, so this can only under-estimate, and under-estimating
            // costs one extra mint.
            $expiresAt = $now + min($this->lifetime, self::MAX_LIFETIME);
        }

        return new GrantedToken((string) $decoded['accessToken'], $expiresAt, $scopes);
    }

    /**
     * A service-account email, checked to be safe in a URL path rather than encoded.
     *
     * `rawurlencode` would turn `@` into `%40`. RFC 3986 lists `@` as a legal
     * path character and Google's own reference shows the email unencoded, so
     * encoding it sends a URL that differs from the documented one for no
     * benefit — and it is not verifiable from here whether their routing treats
     * the two identically.
     *
     * What genuinely must be refused is a `/` or a `:`, either of which breaks
     * the path structure or the `:generateAccessToken` verb suffix. A `:` in
     * particular would let a crafted value address a different method.
     *
     * @throws TokenException
     */
    private static function pathSafeEmail(string $email): string
    {
        if ($email === '' || preg_match('#[/:?\#\s]#', $email) === 1) {
            throw TokenException::notMinted(\sprintf(
                'The service-account email "%s" cannot be placed in a request path: it contains a '
                . 'character that would change which API method is addressed.',
                $email,
            ), 'token.impersonate');
        }

        return $email;
    }

    /** RFC 3339, as `expireTime` carries it. Null when unparsable. */
    private static function parseRfc3339(string $value): ?int
    {
        if ($value === '') {
            return null;
        }

        try {
            return (new \DateTimeImmutable($value))->getTimestamp();
        } catch (\Exception) {
            return null;
        }
    }

    /**
     * Pull the email out of a `…:generateAccessToken` URL.
     *
     * @throws CredentialException
     */
    private static function principalFromUrl(string $url): string
    {
        if (preg_match('#/serviceAccounts/([^:/]+):generateAccessToken#', $url, $m) !== 1) {
            throw new CredentialException(\sprintf(
                'Could not read the target service account from service_account_impersonation_url '
                . '"%s". It should end with /serviceAccounts/<email>:generateAccessToken.',
                $url === '' ? '(absent)' : $url,
            ), 'credential.parse');
        }

        return rawurldecode($m[1]);
    }
}
