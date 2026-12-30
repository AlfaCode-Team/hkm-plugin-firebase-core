<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Credentials;

use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\ValueObjects\EmulatorTarget;
use Plugins\FirebaseCore\Domain\ValueObjects\GrantedToken;

/**
 * The credential for a machine running the emulator suite and nothing else.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY THIS IS NOT A HACK
 * ────────────────────────────────────────────────────────────────────────────
 * The emulators exist so that a developer can work without a billed project,
 * and they accept `Authorization: Bearer owner` as full admin while verifying
 * nothing. The whole point is that there is no credential.
 *
 * Without this type, `FirebaseApp::boot()` ends the ADC chain in a
 * `CredentialException` on exactly the setup the emulators were built for: a
 * laptop with `FIRESTORE_EMULATOR_HOST` set, no key file, and no `gcloud
 * login`. The error names five credential types and none of them is the
 * answer, because the answer is that none is needed.
 *
 * So this is a real member of the chain, and the LAST one: it is reached only
 * when an emulator is configured AND nothing else resolved. A developer who
 * has both a real credential and an emulator keeps the real one — see
 * {@see CredentialResolver::resolve()} — because they may well be emulating one
 * product and using another for real.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * IT CANNOT SIGN, AND SAYS SO
 * ────────────────────────────────────────────────────────────────────────────
 * There is no private key, so there is nothing to sign with. That matters for
 * one thing in particular: a **custom token** is normally an RS256 JWT signed
 * by a service account, and the Auth emulator accepts an UNSIGNED one — but
 * minting that is the Auth plugin's business, not this type's, and it needs the
 * emulator's own algorithm rather than a fake signature from here.
 *
 * {@see self::privateKey()} returns null, which routes signing to `IamSigner`
 * — and that will fail against an emulator, loudly, naming this credential.
 * That is the correct outcome: a silent fake signature would produce a token
 * that is accepted locally and rejected in production, which is the worst
 * possible place to find out.
 */
final class EmulatorCredential implements CredentialSource
{
    /**
     * How long a minted `owner` token claims to live.
     *
     * An hour, matching a real access token, so nothing downstream has to treat
     * it as a special case. The value is never checked by an emulator; it only
     * governs how often {@see \Plugins\FirebaseCore\Infrastructure\Token\ScopedAccessToken}
     * bothers to re-mint a constant.
     */
    public const LIFETIME_SECONDS = 3600;

    /**
     * @param string            $projectId the emulated project
     * @param list<string>      $emulated  the emulator variables in force, for describe()
     */
    public function __construct(
        private readonly string $projectId,
        private readonly array $emulated = [],
    ) {}

    public function type(): string
    {
        return 'emulator';
    }

    public function projectId(): string
    {
        return $this->projectId;
    }

    public function signingEmail(): string
    {
        // The emulator suite's conventional service account. Firebase's own
        // tooling uses this shape for an emulated project, and a custom token
        // minted against the Auth emulator is expected to carry it as `iss`
        // and `sub`. Returning '' instead would make IamSigner fail with "no
        // signing email" rather than with the real reason, which is that an
        // emulator has no IAM to call.
        return \sprintf('firebase-adminsdk@%s.iam.gserviceaccount.com', $this->projectId);
    }

    public function privateKey(): ?string
    {
        return null;
    }

    public function privateKeyId(): ?string
    {
        return null;
    }

    public function mint(array $scopes, int $now): GrantedToken
    {
        // No network call, no exchange. Every emulator accepts this literal.
        return new GrantedToken(
            EmulatorTarget::OWNER_TOKEN,
            $now + self::LIFETIME_SECONDS,
            $scopes,
        );
    }

    public function describe(): string
    {
        if ($this->emulated === []) {
            return 'the emulator suite (no credential)';
        }

        return \sprintf('the emulator suite (no credential; %s)', implode(', ', $this->emulated));
    }

    /**
     * Refuse to be used against production.
     *
     * Called by {@see \Plugins\FirebaseCore\Infrastructure\Transport\GoogleTransport}
     * only in the sense that the transport never asks an emulated URL for a
     * real token; this is the belt to that braces. If a product plugin builds a
     * production `https://` URL while this credential is in force, the request
     * would otherwise go to Google carrying `Bearer owner` and come back 401,
     * which reads as an expired token rather than as "this machine has no
     * credentials at all".
     *
     * @throws CredentialException always
     */
    public function refuseProduction(string $url): never
    {
        throw new CredentialException(\sprintf(
            'This process has no Google credential — it resolved the emulator suite (%s) — but '
            . 'something asked it to call %s, which is not an emulator. Either the emulator '
            . 'variable for that product is not set, or the code built a production URL by hand '
            . 'instead of through FirebaseApp::endpoint().',
            implode(', ', $this->emulated) ?: 'no variables recorded',
            $url,
        ), 'credential.emulator-only');
    }
}
