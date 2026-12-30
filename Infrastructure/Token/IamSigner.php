<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Token;

use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\API\Contracts\GoogleSignerContract;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Infrastructure\Jwt\Jwt;

/**
 * Signs through the IAM Credentials API, for credentials that hold no key.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THIS IS THE FILE THAT MAKES CLOUD RUN WORK
 * ────────────────────────────────────────────────────────────────────────────
 * Two Firebase features are signatures rather than API calls: a **custom token**
 * (which a client exchanges for an ID token) and a **signed Storage URL**. Both
 * need the service account's private key.
 *
 * On Cloud Run, GKE with Workload Identity, App Engine and Cloud Functions —
 * the modern way to deploy this — there is no private key. Credentials come
 * from the metadata server, which mints access tokens and holds nothing to sign
 * with. A library that signs only locally therefore cannot mint a custom token
 * on any of those runtimes, and that is the single most common deployment
 * surprise with `beste/firebase-php`: everything works until the first
 * `createCustomToken()`, which fails with an error about the key.
 *
 * Google's answer is `signBlob`: the IAM Credentials API signs on the service
 * account's behalf, server-side.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE GRANT PEOPLE FORGET
 * ────────────────────────────────────────────────────────────────────────────
 * The caller needs `roles/iam.serviceAccountTokenCreator` ON THE SERVICE
 * ACCOUNT ITSELF — including when the caller *is* that service account, which
 * reads as absurd and is nonetheless required. An account cannot sign as itself
 * without being granted the right to impersonate itself.
 *
 * Google's own message is "Permission iam.serviceAccounts.signBlob denied on
 * resource", which names neither the principal nor where to grant it. So the
 * failure here names both, and the self-grant case explicitly.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * IT COSTS A ROUND TRIP PER SIGNATURE
 * ────────────────────────────────────────────────────────────────────────────
 * {@see self::signsLocally()} returns false so a caller can know. Signing a
 * thousand custom tokens this way is a thousand requests against a quota, and
 * the right answer for that workload is a key file — which is a legitimate
 * reason to use one.
 *
 * NOT VERIFIED: nothing has been signed through this path. The request and
 * response shapes come from the IAM Credentials `signBlob` reference.
 */
final class IamSigner implements GoogleSignerContract
{
    private const IAM_HOST = 'https://iamcredentials.googleapis.com';

    /**
     * @param string       $email     the service account to sign as
     * @param list<string> $delegates an impersonation chain, when signing as an
     *                                account reached through one
     */
    public function __construct(
        private readonly string $email,
        private readonly FirebaseTransportContract $transport,
        private readonly array $delegates = [],
    ) {}

    public function signingEmail(): string
    {
        return $this->email;
    }

    /**
     * @throws TokenException
     * @throws ApiException
     */
    public function sign(string $payload): string
    {
        if ($this->email === '') {
            throw TokenException::notMinted(
                'Cannot sign: this credential has no service-account identity to sign as. A '
                . 'gcloud user credential (type "authorized_user") is a person, not a service '
                . 'account, and signBlob acts only as the latter. Locally, either set '
                . 'FIREBASE_CREDENTIALS to a service-account key file, or configure '
                . 'impersonation.',
                'sign.iam',
            );
        }

        if (preg_match('#[/:?\#\s]#', $this->email) === 1) {
            // A `:` or `/` here would change which API method the path
            // addresses, so it is refused rather than percent-encoded. See
            // ImpersonatedServiceAccount::pathSafeEmail() for the same rule.
            throw TokenException::notMinted(\sprintf(
                'The service-account email "%s" cannot be placed in a request path.',
                $this->email,
            ), 'sign.iam');
        }

        $url = \sprintf(
            '%s/v1/projects/-/serviceAccounts/%s:signBlob',
            self::IAM_HOST,
            $this->email,
        );

        $body = ['payload' => base64_encode($payload)];

        if ($this->delegates !== []) {
            $body['delegates'] = array_map(
                static fn(string $d): string => 'projects/-/serviceAccounts/' . $d,
                $this->delegates,
            );
        }

        $response = $this->transport->send(
            'POST',
            $url,
            Scope::set(Scope::CloudPlatform),
            $body,
            retries: 2,
        );

        if (!$response->ok()) {
            throw ApiException::fromBody(
                $response->status(),
                $response->body(),
                'sign.iam',
                [
                    'service_account' => $this->email,
                    'hint' => \sprintf(
                        'A 403 here means the identity this process runs as lacks '
                        . 'roles/iam.serviceAccountTokenCreator on %s. That grant is made on the '
                        . 'service-account resource (IAM & Admin → Service Accounts → %s → '
                        . 'Permissions → Grant access), not on the project — and it is required '
                        . 'even when the caller IS that same account, because signing as an '
                        . 'account counts as impersonating it. Also check that the IAM Service '
                        . 'Account Credentials API (iamcredentials.googleapis.com) is enabled; it '
                        . 'is not enabled by default on a new project.',
                        $this->email,
                        $this->email,
                    ),
                ],
            );
        }

        /** @var mixed $decoded */
        $decoded = json_decode($response->body(), true);

        if (!\is_array($decoded) || !isset($decoded['signedBlob'])) {
            throw TokenException::notMinted(
                'signBlob answered 200 with no signedBlob.',
                'sign.iam',
            );
        }

        // Standard base64 here, NOT base64url: signBlob is a plain Google API
        // and returns proto bytes field encoding, which is standard base64 with
        // padding. Decoding it as base64url succeeds on most inputs and
        // silently corrupts the ones containing `+` or `/`, producing a
        // signature that fails verification perhaps one time in four.
        $signature = base64_decode((string) $decoded['signedBlob'], true);

        if ($signature === false) {
            throw TokenException::notMinted(
                'signBlob returned a signedBlob that is not valid base64.',
                'sign.iam',
            );
        }

        return $signature;
    }

    /**
     * @throws TokenException
     * @throws ApiException
     */
    public function mintJwt(array $claims): string
    {
        // The key id is not known before signing — signBlob reports which key it
        // used in its response, and the header has to be fixed before it is
        // signed. So `kid` is omitted rather than guessed. Firebase does not
        // require it on a custom token: the Identity Toolkit resolves the key
        // from the `iss` service account.
        $signingInput = Jwt::signingInput($claims);

        return $signingInput . '.' . Jwt::encode($this->sign($signingInput));
    }

    public function signsLocally(): bool
    {
        return false;
    }
}
