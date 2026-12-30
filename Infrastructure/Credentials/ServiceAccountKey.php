<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Credentials;

use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\GrantedToken;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Infrastructure\Jwt\Jwt;

/**
 * A downloaded service-account key: the JSON the Firebase console hands you.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE `\n` PROBLEM IS THE FIRST THING THAT GOES WRONG
 * ────────────────────────────────────────────────────────────────────────────
 * The `private_key` in that JSON is a PEM whose newlines are `\n` escapes. Put
 * it in a `.env`, a Kubernetes secret, or a CI variable and something along the
 * way will deliver the two characters `\` and `n` instead of a newline.
 * openssl then refuses the key with "PEM routines:get_name:no start line",
 * which says nothing about newlines and sends people looking at their clock.
 *
 * So the key is normalised on the way in, and a key that is still not a PEM is
 * refused with a message that names that cause.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE ASSERTION FLOW
 * ────────────────────────────────────────────────────────────────────────────
 * `POST https://oauth2.googleapis.com/token`, form-encoded:
 *
 *   grant_type = urn:ietf:params:oauth:grant-type:jwt-bearer
 *   assertion  = a JWT signed with the private key, claiming
 *                iss = sub = client_email
 *                aud = https://oauth2.googleapis.com/token
 *                scope = the space-delimited scope set
 *                iat, exp — and `exp` may be at most one hour after `iat`
 *
 * A firewall that allows the product host (`firestore.googleapis.com`) but not
 * `oauth2.googleapis.com` fails here, with a connect error naming the wrong
 * host — so the failure message names both.
 *
 * Verified: the flow and claim set match what `hkm-plugin-push`'s own
 * `GoogleAccessToken` does today, and that plugin is in production.
 * NOT verified from this plugin: no token has been minted from this code.
 */
final class ServiceAccountKey implements CredentialSource
{
    public const TOKEN_URL = 'https://oauth2.googleapis.com/token';
    public const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

    /** Google's ceiling on an assertion's lifetime. */
    private const MAX_ASSERTION_LIFETIME = 3600;

    private function __construct(
        private readonly string $projectId,
        private readonly string $clientEmail,
        private readonly string $privateKey,
        private readonly string $privateKeyId,
        private readonly FirebaseTransportContract $transport,
    ) {}

    /**
     * Parse the key material, which may be inline JSON or a path to it.
     *
     * Both are accepted because both are how it arrives: a mounted file on a
     * server, an environment variable in a container. Making the operator
     * convert one into the other is a step at which the private key gets
     * mangled, which is the problem described above.
     *
     * @throws CredentialException
     */
    public static function parse(
        string $credentials,
        FirebaseTransportContract $transport,
        string $projectIdOverride = '',
    ): self {
        $json = self::material($credentials);

        /** @var mixed $decoded */
        $decoded = json_decode($json, true);

        if (!\is_array($decoded)) {
            throw new CredentialException(
                'The Firebase credential is neither valid JSON nor a readable path to a key '
                . 'file. Expected the service-account JSON downloaded from the Firebase console '
                . '(Project settings → Service accounts → Generate new private key), or a path '
                . 'to that file.',
                'credential.parse',
            );
        }

        return self::fromArray($decoded, $transport, $projectIdOverride);
    }

    /**
     * @param array<mixed> $decoded
     *
     * @throws CredentialException
     */
    public static function fromArray(
        array $decoded,
        FirebaseTransportContract $transport,
        string $projectIdOverride = '',
    ): self {
        $type = (string) ($decoded['type'] ?? '');

        if ($type !== 'service_account') {
            throw new CredentialException(\sprintf(
                'The Firebase credential has type "%s"; a server needs a "service_account" key. '
                . 'An OAuth client ID (type "authorized_user") cannot sign a server-to-server '
                . 'assertion, and a Web API key is not a credential at all.',
                $type === '' ? '(absent)' : $type,
            ), 'credential.parse', ['type' => $type]);
        }

        $email = trim((string) ($decoded['client_email'] ?? ''));
        $key   = (string) ($decoded['private_key'] ?? '');

        if ($email === '' || $key === '') {
            throw new CredentialException(
                'The service-account JSON is missing client_email or private_key. A key file '
                . 'truncated by a secret manager with a size limit looks exactly like this.',
                'credential.parse',
            );
        }

        $projectId = $projectIdOverride !== ''
            ? $projectIdOverride
            : trim((string) ($decoded['project_id'] ?? ''));

        return new self(
            $projectId,
            $email,
            self::normaliseKey($key),
            (string) ($decoded['private_key_id'] ?? ''),
            $transport,
        );
    }

    public function type(): string
    {
        return 'service_account';
    }

    public function projectId(): string
    {
        return $this->projectId;
    }

    public function signingEmail(): string
    {
        return $this->clientEmail;
    }

    /**
     * @throws CredentialException when the key is not a PEM
     */
    public function privateKey(): ?string
    {
        if (!str_contains($this->privateKey, '-----BEGIN')) {
            throw new CredentialException(
                'The service-account private_key is not a PEM: it must contain a '
                . '"-----BEGIN PRIVATE KEY-----" line. The usual cause is an environment value '
                . 'whose \\n escapes were never turned into real newlines. openssl\'s own error '
                . 'for this ("PEM routines:get_name:no start line") does not mention newlines.',
                'credential.key',
            );
        }

        return $this->privateKey;
    }

    public function privateKeyId(): ?string
    {
        return $this->privateKeyId === '' ? null : $this->privateKeyId;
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
                'Refusing to mint a token with no scopes: Google would issue one with no '
                . 'permissions and every subsequent call would fail with PERMISSION_DENIED, '
                . 'which reads like an IAM problem rather than a missing scope.',
                'token.exchange',
            );
        }

        $assertion = Jwt::rs256([
            'iss'   => $this->clientEmail,
            'sub'   => $this->clientEmail,
            'aud'   => self::TOKEN_URL,
            'scope' => Scope::delimit($scopes),
            'iat'   => $now,
            'exp'   => $now + self::MAX_ASSERTION_LIFETIME,
        ], $this->privateKey(), $this->privateKeyId());

        // `public()` because the assertion IS the credential here: there is no
        // bearer token to attach, and attaching one would be circular.
        $response = $this->transport->public(
            'POST',
            self::TOKEN_URL,
            [
                'form' => [
                    'grant_type' => self::GRANT_TYPE,
                    'assertion'  => $assertion,
                ],
            ],
            retries: 2,
        );

        if (!$response->ok()) {
            throw ApiException::fromBody(
                $response->status(),
                $response->body(),
                'token.exchange',
                [
                    'client_email' => $this->clientEmail,
                    'scopes'       => $scopes,
                    // Not the key, nor the assertion: a fingerprint, so two
                    // deployments with different keys are distinguishable in a
                    // log without the log holding either key.
                    'key_id'       => $this->privateKeyId,
                    'hint'         => self::hintFor($response->body()),
                ],
            );
        }

        return self::readToken($response->body(), $now, $scopes);
    }

    public function describe(): string
    {
        return \sprintf('service-account key (%s)', $this->clientEmail);
    }

    /**
     * What to check first, for the token-endpoint errors that mislead.
     *
     * ────────────────────────────────────────────────────────────────────────
     * `invalid_grant` HAS TWO CAUSES THAT LOOK IDENTICAL
     * ────────────────────────────────────────────────────────────────────────
     * The key has been revoked or deleted, OR this machine's clock is wrong.
     * Google's own `error_description` does not distinguish them, and the two
     * demand completely different responses — one is a credential rotation,
     * the other is NTP.
     *
     * The clock is named first because it is far cheaper to rule out, and
     * because an assertion is signed with `iat`/`exp` from this machine: a skew
     * of more than a few minutes invalidates every assertion this server will
     * ever mint, so the symptom is total rather than intermittent.
     *
     * This diagnosis is carried over from `hkm-plugin-push`, where it was
     * learned, and it belongs here because it is a property of Google's token
     * endpoint rather than of Cloud Messaging.
     */
    private static function hintFor(string $body): string
    {
        /** @var mixed $decoded */
        $decoded = json_decode($body, true);

        $error = \is_array($decoded) && \is_string($decoded['error'] ?? null)
            ? $decoded['error']
            : '';

        return match ($error) {
            'invalid_grant' => 'invalid_grant has two common causes that look identical: this '
                . 'machine\'s clock is wrong, or the service-account key has been revoked or '
                . 'deleted. Check the clock FIRST — it is much cheaper to rule out, and a skew of '
                . 'more than a few minutes invalidates every assertion this server mints, so the '
                . 'failure is total rather than intermittent.',

            'invalid_client' => 'invalid_client means Google does not recognise the client_email in '
                . 'the assertion. The service account has been deleted, or the key belongs to a '
                . 'different project than the one it is being used against.',

            'invalid_scope' => 'invalid_scope means one of the requested scopes is not a real scope '
                . 'string or is not enabled for this project. Check the exact spelling against the '
                . 'product\'s own reference — a wrong scope is accepted by nothing and rejected here.',

            default => 'This exchange is the only request that can tell you the key itself is '
                . 'wrong. The product APIs answer 401 without saying why, so a failure here is '
                . 'worth reading carefully before looking at the product\'s configuration.',
        };
    }

    /**
     * @param list<string> $scopes
     *
     * @throws TokenException
     */
    public static function readToken(string $body, int $now, array $scopes): GrantedToken
    {
        /** @var mixed $decoded */
        $decoded = json_decode($body, true);

        if (!\is_array($decoded) || !isset($decoded['access_token'])) {
            throw TokenException::notMinted(
                'Google\'s token endpoint answered 200 with a body holding no access_token. If '
                . 'something other than Google is answering for oauth2.googleapis.com — a '
                . 'captive portal, a corporate TLS proxy, a DNS hijack — this is what it looks '
                . 'like.',
                'token.exchange',
            );
        }

        return GrantedToken::expiringIn(
            (string) $decoded['access_token'],
            (int) ($decoded['expires_in'] ?? 0),
            $now,
            $scopes,
        );
    }

    /**
     * Inline JSON, or the contents of the file it points at.
     *
     * @throws CredentialException
     */
    private static function material(string $credentials): string
    {
        $credentials = trim($credentials);

        if ($credentials === '') {
            throw new CredentialException(
                'No Firebase credential was supplied.',
                'credential.parse',
            );
        }

        // A JSON document is the common case and is recognised without touching
        // the filesystem — important because a 2 KB key in an env var must not
        // be passed to is_file(), which on some platforms logs a warning for a
        // path that long.
        if (str_starts_with($credentials, '{')) {
            return $credentials;
        }

        if (!is_file($credentials)) {
            throw new CredentialException(\sprintf(
                'The Firebase credential looks like a path, but no file exists at "%s". A '
                . 'relative path is resolved against the process working directory, which under '
                . 'PHP-FPM is not the project root — use an absolute path.',
                $credentials,
            ), 'credential.parse', ['path' => $credentials]);
        }

        if (!is_readable($credentials)) {
            throw new CredentialException(\sprintf(
                'The Firebase credential file at "%s" exists but is not readable by this process '
                . '(running as %s). A key file is usually mode 0600 and owned by the deploying '
                . 'user, not by the web server.',
                $credentials,
                self::processUser(),
            ), 'credential.parse', ['path' => $credentials]);
        }

        $contents = file_get_contents($credentials);

        if ($contents === false || trim($contents) === '') {
            throw new CredentialException(\sprintf(
                'The Firebase credential file at "%s" is empty.',
                $credentials,
            ), 'credential.parse', ['path' => $credentials]);
        }

        return $contents;
    }

    /**
     * Turn `\n` escapes into real newlines, and normalise line endings.
     *
     * CRLF is stripped as well: a key that went through a Windows editor or a
     * CI variable set from a Windows runner carries them, and openssl refuses a
     * PEM whose base64 lines end CRLF.
     */
    private static function normaliseKey(string $key): string
    {
        $key = str_replace(['\\r\\n', '\\n', "\r\n", "\r"], "\n", $key);

        return trim($key) . "\n";
    }

    private static function processUser(): string
    {
        if (\function_exists('posix_geteuid') && \function_exists('posix_getpwuid')) {
            $info = posix_getpwuid(posix_geteuid());

            if (\is_array($info) && isset($info['name'])) {
                return (string) $info['name'];
            }
        }

        return 'unknown user';
    }
}
