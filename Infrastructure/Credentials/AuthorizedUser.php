<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Credentials;

use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\ValueObjects\GrantedToken;

/**
 * What `gcloud auth application-default login` leaves behind.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THIS IS A PERSON, NOT A SERVICE ACCOUNT
 * ────────────────────────────────────────────────────────────────────────────
 * A developer who has run that command has a refresh token at
 * `~/.config/gcloud/application_default_credentials.json`, and the whole point
 * of Application Default Credentials is that the same code works on their
 * laptop and in production without a key file anywhere.
 *
 * Three consequences that bite, in the order people hit them:
 *
 *   1. **It carries no project id.** The file holds a client id, a client
 *      secret and a refresh token, and nothing else. So a laptop with `gcloud`
 *      logged in still needs `FIREBASE_PROJECT_ID` set — and this is the single
 *      most common local-setup failure, because everything looks configured.
 *   2. **It cannot sign.** There is no private key, and `signBlob` acts as a
 *      *service account*, which this is not. Custom tokens therefore need
 *      either a key file or an impersonation target locally.
 *   3. **It has no service-account email,** so a message naming "the service
 *      account" is misleading. {@see self::signingEmail()} returns ''.
 *
 * The scope set is also ignored by Google for this grant: a refresh-token
 * exchange returns a token with whatever scopes the user consented to at login,
 * which for `application-default login` is a broad set. Asking for a narrow
 * scope here does not narrow it. That is a reason to prefer a key file or
 * impersonation for anything but local development.
 */
final class AuthorizedUser implements CredentialSource
{
    public const TOKEN_URL = 'https://oauth2.googleapis.com/token';

    private function __construct(
        private readonly string $clientId,
        private readonly string $clientSecret,
        private readonly string $refreshToken,
        private readonly string $quotaProjectId,
        private readonly FirebaseTransportContract $transport,
    ) {}

    /**
     * @param array<mixed> $decoded
     *
     * @throws CredentialException
     */
    public static function fromArray(array $decoded, FirebaseTransportContract $transport): self
    {
        $clientId     = trim((string) ($decoded['client_id'] ?? ''));
        $clientSecret = (string) ($decoded['client_secret'] ?? '');
        $refreshToken = (string) ($decoded['refresh_token'] ?? '');

        if ($clientId === '' || $clientSecret === '' || $refreshToken === '') {
            throw new CredentialException(
                'An "authorized_user" credential needs client_id, client_secret and '
                . 'refresh_token. Re-run `gcloud auth application-default login` to rewrite it.',
                'credential.parse',
            );
        }

        return new self(
            $clientId,
            $clientSecret,
            $refreshToken,
            // `quota_project_id` is gcloud's record of which project to bill
            // and is the closest thing this file has to a project id. It is
            // used as a FALLBACK only: it is set by
            // `gcloud auth application-default set-quota-project` and is
            // frequently absent or stale, so an explicit FIREBASE_PROJECT_ID
            // always wins.
            trim((string) ($decoded['quota_project_id'] ?? '')),
            $transport,
        );
    }

    public function type(): string
    {
        return 'authorized_user';
    }

    public function projectId(): string
    {
        return $this->quotaProjectId;
    }

    public function signingEmail(): string
    {
        // A person, not a service account. Returning the user's email here
        // would be worse than returning nothing: it would be put into a custom
        // token's `iss`, where Firebase requires a service account and answers
        // with an error about the key rather than about the account.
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
     * @throws ApiException
     */
    public function mint(array $scopes, int $now): GrantedToken
    {
        $response = $this->transport->public(
            'POST',
            self::TOKEN_URL,
            [
                'form' => [
                    'grant_type'    => 'refresh_token',
                    'client_id'     => $this->clientId,
                    'client_secret' => $this->clientSecret,
                    'refresh_token' => $this->refreshToken,
                ],
            ],
            retries: 2,
        );

        if (!$response->ok()) {
            throw ApiException::fromBody(
                $response->status(),
                $response->body(),
                'token.refresh',
                [
                    'client_id' => $this->clientId,
                    'hint'      => 'A revoked or expired refresh token answers invalid_grant. '
                        . 'Re-run `gcloud auth application-default login`.',
                ],
            );
        }

        // The same response shape as the assertion flow, so the same reader —
        // the scopes recorded are what was ASKED for, which for this grant is
        // not necessarily what was granted. See the class docblock.
        return ServiceAccountKey::readToken($response->body(), $now, $scopes);
    }

    public function describe(): string
    {
        return \sprintf(
            'gcloud user credential (client %s%s)',
            substr($this->clientId, 0, 12),
            $this->quotaProjectId !== '' ? ', quota project ' . $this->quotaProjectId : '',
        );
    }

    /**
     * Where `gcloud` writes it.
     *
     * Windows uses APPDATA rather than a dotfile under HOME, and a container
     * that sets neither has no gcloud credential to find.
     */
    public static function wellKnownPath(): ?string
    {
        $file = 'application_default_credentials.json';

        $appData = getenv('APPDATA');

        if (\is_string($appData) && $appData !== '') {
            $path = $appData . \DIRECTORY_SEPARATOR . 'gcloud' . \DIRECTORY_SEPARATOR . $file;

            if (is_file($path)) {
                return $path;
            }
        }

        $home = getenv('HOME');

        if (\is_string($home) && $home !== '') {
            $path = $home . '/.config/gcloud/' . $file;

            if (is_file($path)) {
                return $path;
            }
        }

        return null;
    }
}
