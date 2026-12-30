<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Credentials;

use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\GrantedToken;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;

/**
 * The credential a Google Cloud runtime already has: Cloud Run, GCE, GKE,
 * App Engine, Cloud Functions.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * NO SECRET EXISTS, WHICH IS THE POINT
 * ────────────────────────────────────────────────────────────────────────────
 * The runtime exposes a link-local HTTP service at `metadata.google.internal`
 * (169.254.169.254) which hands out access tokens for the attached service
 * account. There is no key file to commit, to rotate, or to leak. This is what
 * Google's own documentation now recommends over a downloaded key, and it is
 * the credential this plugin tries SECOND, after an explicit one.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE SSRF GUARD BLOCKS THIS, AND THAT GUARD IS CORRECT
 * ────────────────────────────────────────────────────────────────────────────
 * `hkm-plugin-http-client`'s `OutboundTarget` refuses link-local addresses,
 * naming 169.254.169.254 specifically, because "fetch this URL" reaching the
 * metadata service is the canonical SSRF escalation — it hands out IAM tokens
 * to anyone who can make the server issue a GET.
 *
 * That guard is off by default (`HTTP_CLIENT_BLOCK_PRIVATE`), so this works in
 * a default project and breaks in a hardened one. Since the hardened setting is
 * the right one, this request opts out EXPLICITLY with `block_private => false`
 * rather than depending on the global default.
 *
 * The opt-out is safe here and nowhere else: this URL is a constant in this
 * file. It is not built from a request, a config value, or anything a user can
 * influence, so there is no input for an attacker to steer. A plugin that
 * passes `block_private => false` for a URL it did not hard-code has
 * reintroduced the vulnerability the guard exists for.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * IT CANNOT SIGN
 * ────────────────────────────────────────────────────────────────────────────
 * There is no private key here, so custom tokens and signed Storage URLs need
 * the IAM Credentials API. {@see \Plugins\FirebaseCore\Infrastructure\Token\IamSigner}.
 *
 * NOT VERIFIED: this has never run on a Google Cloud runtime from this plugin.
 * The endpoint paths and the `Metadata-Flavor: Google` requirement come from
 * Google's published metadata-server reference.
 */
final class MetadataServer implements CredentialSource
{
    /**
     * The documented hostname.
     *
     * Preferred over the bare IP because on GKE the name resolves through the
     * cluster's DNS to the node's metadata proxy, which applies Workload
     * Identity. Hitting 169.254.169.254 directly there gets the NODE's service
     * account instead of the pod's — a different, usually more privileged,
     * identity, and nothing in the response says so.
     */
    private const HOST = 'http://metadata.google.internal';

    private const TOKEN_PATH   = '/computeMetadata/v1/instance/service-accounts/default/token';
    private const EMAIL_PATH   = '/computeMetadata/v1/instance/service-accounts/default/email';
    private const PROJECT_PATH = '/computeMetadata/v1/project/project-id';

    /** Short: this is a link-local address, so a slow answer means it is absent. */
    private const PROBE_TIMEOUT = 3;

    private ?string $cachedEmail = null;
    private ?string $cachedProject = null;

    public function __construct(
        private readonly FirebaseTransportContract $transport,
        private readonly int $timeout = self::PROBE_TIMEOUT,
    ) {}

    /**
     * Whether a metadata server is answering.
     *
     * Used by the ADC chain to decide whether this source is available at all.
     * Deliberately cheap and short-timeout: on a laptop there is nothing at
     * this address, and the chain must not stall for 15 seconds discovering
     * that. Any failure is "not available" rather than an error — being absent
     * is the normal case off Google Cloud.
     */
    public function isAvailable(): bool
    {
        try {
            return $this->get(self::PROJECT_PATH) !== null;
        } catch (\Throwable) {
            return false;
        }
    }

    public function type(): string
    {
        return 'metadata';
    }

    public function projectId(): string
    {
        return $this->cachedProject ??= ($this->get(self::PROJECT_PATH) ?? '');
    }

    public function signingEmail(): string
    {
        return $this->cachedEmail ??= ($this->get(self::EMAIL_PATH) ?? '');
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
     */
    public function mint(array $scopes, int $now): GrantedToken
    {
        if ($scopes === []) {
            throw TokenException::notMinted(
                'Refusing to mint a token with no scopes.',
                'token.metadata',
            );
        }

        // The metadata server takes `scopes` as a COMMA-delimited query
        // parameter, where the OAuth2 token endpoint takes `scope` (singular)
        // space-delimited in a form body. Using one convention for both yields
        // a token scoped to a single nonsense scope string, which Google issues
        // without complaint and which then fails PERMISSION_DENIED everywhere.
        $response = $this->request(self::TOKEN_PATH, ['scopes' => implode(',', $scopes)]);

        if ($response === null) {
            throw ApiException::transport(
                'The Google Cloud metadata server did not answer. This credential only exists on '
                . 'Cloud Run, GCE, GKE, App Engine and Cloud Functions.',
                'token.metadata',
            );
        }

        if (!$response->ok()) {
            throw ApiException::fromBody(
                $response->status(),
                $response->body(),
                'token.metadata',
                ['scopes' => $scopes],
            );
        }

        /** @var mixed $decoded */
        $decoded = json_decode($response->body(), true);

        if (!\is_array($decoded) || !isset($decoded['access_token'])) {
            throw TokenException::notMinted(
                'The metadata server answered 200 with no access_token. On GKE this is what a '
                . 'missing Workload Identity binding looks like: the metadata proxy answers, but '
                . 'has no service account to issue for.',
                'token.metadata',
            );
        }

        return GrantedToken::expiringIn(
            (string) $decoded['access_token'],
            (int) ($decoded['expires_in'] ?? 0),
            $now,
            $scopes,
        );
    }

    public function describe(): string
    {
        $email = $this->cachedEmail ?? '(not yet read)';

        return \sprintf('Google Cloud metadata server (%s)', $email);
    }

    /** A metadata value as a trimmed string, or null when unavailable. */
    private function get(string $path): ?string
    {
        $response = $this->request($path);

        if ($response === null || !$response->ok()) {
            return null;
        }

        $value = trim($response->body());

        return $value === '' ? null : $value;
    }

    /**
     * @param array<string, string> $query
     */
    private function request(string $path, array $query = []): ?\AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse
    {
        try {
            return $this->transport->public('GET', self::HOST . $path, [
                // The scope set rides here. Dropping it does NOT fail: the
                // metadata server answers with a token carrying the instance's
                // default scopes, which is usually narrower, and the request
                // that uses it fails later with PERMISSION_DENIED naming a
                // missing scope rather than a missing parameter.
                'query' => $query,

                // Required. Its absence is how the metadata server refuses a
                // request that came from a browser following a link — a header
                // a cross-origin request cannot set. Without it: 403.
                'headers' => ['Metadata-Flavor' => 'Google'],

                // See the class docblock. Safe only because this URL is a
                // constant in this file.
                'block_private' => false,

                'timeout'         => $this->timeout,
                'connect_timeout' => $this->timeout,
            ], retries: 0);
        } catch (\Throwable) {
            // Absent is the normal case off Google Cloud; the caller decides
            // whether that is a failure.
            return null;
        }
    }

    /**
     * The scopes a Firebase deployment should attach to the runtime.
     *
     * Not used by this class — recorded because the mistake it prevents is
     * invisible: a Compute Engine instance is created with a restricted scope
     * set by default, and a token minted here is silently narrowed to it no
     * matter what this code asks for. A Firestore call then fails
     * PERMISSION_DENIED with a correct-looking IAM configuration.
     *
     * @return list<string>
     */
    public static function recommendedInstanceScopes(): array
    {
        return Scope::set(Scope::CloudPlatform);
    }
}
