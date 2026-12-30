<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Token;

use Plugins\FirebaseCore\API\Contracts\GoogleSignerContract;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Infrastructure\Credentials\CredentialSource;
use Plugins\FirebaseCore\Infrastructure\Jwt\Jwt;

/**
 * Signs with the service account's own private key, in-process.
 *
 * The fast path, available only when the credential is a downloaded key file.
 * A signature costs microseconds and no network, which matters where signing
 * happens per item rather than per request — minting a custom token for each of
 * a thousand users, or signing a Storage URL per object in a listing.
 *
 * {@see IamSigner} is the fallback for every other credential type.
 */
final class LocalKeySigner implements GoogleSignerContract
{
    public function __construct(private readonly CredentialSource $source) {}

    /** Whether this credential can sign locally at all. */
    public static function isPossibleFor(CredentialSource $source): bool
    {
        try {
            return $source->privateKey() !== null && $source->signingEmail() !== '';
        } catch (\Throwable) {
            // privateKey() throws for a key that is present but not a PEM. That
            // is a configuration error worth surfacing, but not here: reporting
            // "cannot sign locally" would silently fall back to the IAM path and
            // hide a broken key behind a slower one that happens to work.
            return true;
        }
    }

    public function signingEmail(): string
    {
        return $this->source->signingEmail();
    }

    public function sign(string $payload): string
    {
        $key = $this->source->privateKey();

        if ($key === null) {
            throw TokenException::notMinted(
                'This credential holds no private key, so it cannot sign locally. Use IamSigner.',
                'sign.local',
            );
        }

        $privateKey = openssl_pkey_get_private($key);

        if ($privateKey === false) {
            throw TokenException::notMinted(
                'openssl refused the service-account private key. The usual cause is an '
                . 'environment value whose \\n escapes were never turned into real newlines.',
                'sign.local',
            );
        }

        $signature = '';

        if (openssl_sign($payload, $signature, $privateKey, OPENSSL_ALGO_SHA256) === false) {
            throw TokenException::notMinted('openssl_sign failed.', 'sign.local');
        }

        return $signature;
    }

    public function mintJwt(array $claims): string
    {
        $key = $this->source->privateKey();

        if ($key === null) {
            throw TokenException::notMinted(
                'This credential holds no private key, so it cannot mint a JWT locally.',
                'sign.local',
            );
        }

        return Jwt::rs256($claims, $key, $this->source->privateKeyId());
    }

    public function signsLocally(): bool
    {
        return true;
    }
}
