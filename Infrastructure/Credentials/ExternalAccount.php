<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Credentials;

use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\GrantedToken;

/**
 * Workload Identity Federation: reach Google with a non-Google identity.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT PROBLEM THIS SOLVES
 * ────────────────────────────────────────────────────────────────────────────
 * The deployment is on EKS, AKS, GitHub Actions, or anywhere that is not Google
 * Cloud, and it needs to reach Firestore. The options used to be: put a Google
 * service-account key in that platform's secret store, and accept that a
 * long-lived Google key now lives outside Google with no rotation story.
 *
 * Federation removes the key. The workload already has an identity its own
 * platform vouches for — an OIDC token from the Kubernetes API server, GitHub's
 * `ACTIONS_ID_TOKEN`, an AWS instance role. Google's Security Token Service
 * exchanges that for a Google access token, having been configured to trust
 * that issuer for that pool.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * TWO HOPS, AND THE SECOND IS OPTIONAL
 * ────────────────────────────────────────────────────────────────────────────
 *   1. STS exchange: the external token becomes a Google *federated* token,
 *      which acts as the pool principal.
 *   2. Impersonation, when `service_account_impersonation_url` is present: that
 *      federated token mints a token for a real service account.
 *
 * Without hop 2 the token acts as `principal://iam.googleapis.com/…/subject/…`,
 * which most Firebase APIs will not accept. With it, it acts as a normal
 * service account. Configurations in the wild nearly always include hop 2, and
 * a library that implements only hop 1 appears to work right up until the first
 * Firestore call answers PERMISSION_DENIED for a principal nobody granted
 * anything to.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT IS NOT IMPLEMENTED, AND WHY IT SAYS SO
 * ────────────────────────────────────────────────────────────────────────────
 *   - **AWS** (`credential_source.environment_id = aws1`) needs SigV4-signed
 *     GetCallerIdentity request construction. Refused by name.
 *   - **`executable`** sources run an arbitrary command from a config file to
 *     produce a token. Refused deliberately: a credential file that can execute
 *     is a code-execution primitive, and this plugin will not grow one.
 *
 * Both refuse with a message naming the unsupported kind rather than failing as
 * "no credential", which would send an operator to the wrong place.
 *
 * NOT VERIFIED: no federated token has been exchanged from this code. The
 * parameter names come from the STS token-exchange reference (RFC 8693 as
 * Google profiles it).
 */
final class ExternalAccount implements CredentialSource
{
    public const DEFAULT_STS_URL = 'https://sts.googleapis.com/v1/token';
    public const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';
    public const REQUESTED_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

    /**
     * @param string                $audience       the workload identity pool provider resource
     * @param string                $subjectTokenType e.g. urn:ietf:params:oauth:token-type:jwt
     * @param array<string, mixed>  $credentialSource how to obtain the external token
     * @param ?string               $impersonationUrl hop 2, when configured
     * @param ?string               $workforcePoolUserProject for workforce pools only
     */
    public function __construct(
        private readonly string $audience,
        private readonly string $subjectTokenType,
        private readonly array $credentialSource,
        private readonly FirebaseTransportContract $transport,
        private readonly string $tokenUrl = self::DEFAULT_STS_URL,
        private readonly ?string $impersonationUrl = null,
        private readonly ?string $workforcePoolUserProject = null,
        private readonly string $projectId = '',
    ) {}

    /**
     * @param array<mixed> $decoded an `external_account` ADC file
     *
     * @throws CredentialException
     */
    public static function fromArray(array $decoded, FirebaseTransportContract $transport): self
    {
        $audience = trim((string) ($decoded['audience'] ?? ''));

        if ($audience === '') {
            throw new CredentialException(
                'An "external_account" credential needs an audience: the full workload identity '
                . 'pool provider resource name, beginning //iam.googleapis.com/projects/.',
                'credential.parse',
            );
        }

        /** @var mixed $source */
        $source = $decoded['credential_source'] ?? null;

        if (!\is_array($source)) {
            throw new CredentialException(
                'An "external_account" credential needs a credential_source object saying where '
                . 'the external token comes from (a file, or a URL).',
                'credential.parse',
            );
        }

        /** @var array<string, mixed> $source */
        self::refuseUnsupported($source);

        return new self(
            audience:         $audience,
            subjectTokenType: (string) ($decoded['subject_token_type'] ?? ''),
            credentialSource: $source,
            transport:        $transport,
            tokenUrl:         (string) ($decoded['token_url'] ?? self::DEFAULT_STS_URL),
            impersonationUrl: self::nullableString($decoded['service_account_impersonation_url'] ?? null),
            workforcePoolUserProject: self::nullableString($decoded['workforce_pool_user_project'] ?? null),
            // Not a standard field of this file; set by some tooling and used
            // only as a fallback behind FIREBASE_PROJECT_ID.
            projectId:        trim((string) ($decoded['quota_project_id'] ?? '')),
        );
    }

    public function type(): string
    {
        return 'external_account';
    }

    public function projectId(): string
    {
        return $this->projectId;
    }

    public function signingEmail(): string
    {
        // Only hop 2 produces a real service-account identity. Without it there
        // is no account to sign as, and returning the pool principal would put
        // a `principal://…` URI into a custom token's `iss`, which Firebase
        // rejects with an error about the key.
        if ($this->impersonationUrl === null) {
            return '';
        }

        if (preg_match('#/serviceAccounts/([^:/]+):generateAccessToken#', $this->impersonationUrl, $m) === 1) {
            return rawurldecode($m[1]);
        }

        return '';
    }

    public function privateKey(): ?string
    {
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
     * @throws CredentialException
     */
    public function mint(array $scopes, int $now): GrantedToken
    {
        $subjectToken = $this->readSubjectToken();

        $form = [
            'grant_type'           => self::GRANT_TYPE,
            'audience'             => $this->audience,
            'requested_token_type' => self::REQUESTED_TOKEN_TYPE,
            'subject_token'        => $subjectToken,
            'subject_token_type'   => $this->subjectTokenType,
            // When hop 2 follows, the STS token only has to be good enough to
            // call the IAM Credentials API, and the FINAL scopes are requested
            // there. Asking STS for the product scopes instead yields a
            // federated token the pool principal was never granted, and the
            // failure surfaces two calls later.
            'scope'                => $this->impersonationUrl !== null
                ? 'https://www.googleapis.com/auth/cloud-platform'
                : implode(' ', $scopes),
        ];

        if ($this->workforcePoolUserProject !== null) {
            // Required for a workforce pool (human identities) and forbidden
            // for a workload pool (machine identities). Sending it for the
            // wrong pool type is an INVALID_ARGUMENT naming neither.
            $form['options'] = json_encode(
                ['userProject' => $this->workforcePoolUserProject],
                JSON_THROW_ON_ERROR,
            );
        }

        $response = $this->transport->public('POST', $this->tokenUrl, ['form' => $form], retries: 2);

        if (!$response->ok()) {
            throw ApiException::fromBody(
                $response->status(),
                $response->body(),
                'token.federate',
                [
                    'audience' => $this->audience,
                    'hint'     => 'An invalid_grant here usually means the pool provider\'s '
                        . 'attribute condition rejected the external token, or its issuer/audience '
                        . 'does not match what the provider was configured to trust.',
                ],
            );
        }

        $federated = ServiceAccountKey::readToken($response->body(), $now, $scopes);

        if ($this->impersonationUrl === null) {
            return $federated;
        }

        return $this->impersonate($federated, $scopes, $now);
    }

    public function describe(): string
    {
        $pool = preg_match('#/workloadIdentityPools/([^/]+)#', $this->audience, $m) === 1
            ? $m[1]
            : 'pool';

        return \sprintf(
            'workload identity federation (%s%s)',
            $pool,
            $this->impersonationUrl !== null ? ' → ' . $this->signingEmail() : '',
        );
    }

    /**
     * Hop 2: the federated token mints a service-account token.
     *
     * @param list<string> $scopes
     *
     * @throws ApiException
     * @throws TokenException
     */
    private function impersonate(GrantedToken $federated, array $scopes, int $now): GrantedToken
    {
        $response = $this->transport->public('POST', (string) $this->impersonationUrl, [
            'json'    => ['scope' => array_values($scopes), 'lifetime' => '3600s'],
            'headers' => ['Authorization' => $federated->header()],
        ], retries: 2);

        if (!$response->ok()) {
            throw ApiException::fromBody(
                $response->status(),
                $response->body(),
                'token.federate.impersonate',
                [
                    'hint' => 'A 403 means the pool principal lacks '
                        . 'roles/iam.workloadIdentityUser on the target service account.',
                ],
            );
        }

        /** @var mixed $decoded */
        $decoded = json_decode($response->body(), true);

        if (!\is_array($decoded) || !isset($decoded['accessToken'])) {
            throw TokenException::notMinted(
                'The impersonation step answered 200 with no accessToken.',
                'token.federate.impersonate',
            );
        }

        $expiresAt = isset($decoded['expireTime'])
            ? strtotime((string) $decoded['expireTime'])
            : false;

        return new GrantedToken(
            (string) $decoded['accessToken'],
            $expiresAt === false ? $now + 3600 : $expiresAt,
            $scopes,
        );
    }

    /**
     * Obtain the external token the platform vouches with.
     *
     * @throws CredentialException
     */
    private function readSubjectToken(): string
    {
        if (isset($this->credentialSource['file'])) {
            $path = (string) $this->credentialSource['file'];

            if (!is_file($path) || !is_readable($path)) {
                throw new CredentialException(\sprintf(
                    'The federated credential\'s subject token file "%s" is missing or '
                    . 'unreadable. On Kubernetes this is a projected service-account token volume '
                    . '— if the pod spec has no such volume, nothing writes it.',
                    $path,
                ), 'credential.federate', ['path' => $path]);
            }

            $contents = (string) file_get_contents($path);

            return $this->extract($contents, 'file ' . $path);
        }

        if (isset($this->credentialSource['url'])) {
            $url = (string) $this->credentialSource['url'];

            /** @var mixed $headers */
            $headers = $this->credentialSource['headers'] ?? [];

            $response = $this->transport->public('GET', $url, [
                'headers' => \is_array($headers) ? $headers : [],
            ], retries: 1);

            if (!$response->ok()) {
                throw new CredentialException(\sprintf(
                    'The federated credential\'s subject token URL answered HTTP %d.',
                    $response->status(),
                ), 'credential.federate', ['url' => $url, 'status' => $response->status()]);
            }

            return $this->extract($response->body(), 'url ' . $url);
        }

        throw new CredentialException(
            'The credential_source names neither a file nor a url.',
            'credential.federate',
        );
    }

    /**
     * Pull the token out, honouring `format`.
     *
     * With no `format` the whole body IS the token. With `format.type = json`
     * the token is one field of a JSON object — and the field name is
     * configurable because different platforms use different ones.
     *
     * @throws CredentialException
     */
    private function extract(string $raw, string $where): string
    {
        /** @var mixed $format */
        $format = $this->credentialSource['format'] ?? null;

        if (!\is_array($format) || ($format['type'] ?? 'text') !== 'json') {
            $token = trim($raw);

            if ($token === '') {
                throw new CredentialException(
                    \sprintf('The subject token from %s is empty.', $where),
                    'credential.federate',
                );
            }

            return $token;
        }

        $field = (string) ($format['subject_token_field_name'] ?? 'access_token');

        /** @var mixed $decoded */
        $decoded = json_decode($raw, true);

        if (!\is_array($decoded) || !isset($decoded[$field]) || !\is_scalar($decoded[$field])) {
            throw new CredentialException(\sprintf(
                'The subject token from %s was declared JSON with the token in field "%s", and '
                . 'that field is absent or not a string.',
                $where,
                $field,
            ), 'credential.federate');
        }

        return (string) $decoded[$field];
    }

    /**
     * @param array<string, mixed> $source
     *
     * @throws CredentialException
     */
    private static function refuseUnsupported(array $source): void
    {
        $environmentId = (string) ($source['environment_id'] ?? '');

        if (str_starts_with($environmentId, 'aws')) {
            throw new CredentialException(
                'This is an AWS workload-identity credential (environment_id "' . $environmentId
                . '"), which needs a SigV4-signed GetCallerIdentity request this plugin does not '
                . 'build. Use a service-account key, or configure the AWS workload to present an '
                . 'OIDC token through a file or url credential_source instead.',
                'credential.parse',
                ['environment_id' => $environmentId],
            );
        }

        if (isset($source['executable'])) {
            throw new CredentialException(
                'This credential uses an "executable" source, which runs a command named in the '
                . 'credential file to produce a token. That is refused deliberately and will not '
                . 'be implemented: it turns a config file into arbitrary code execution. Have the '
                . 'command write its token to a file and use a "file" credential_source.',
                'credential.parse',
            );
        }
    }

    private static function nullableString(mixed $value): ?string
    {
        if (!\is_string($value)) {
            return null;
        }

        $trimmed = trim($value);

        return $trimmed === '' ? null : $trimmed;
    }
}
