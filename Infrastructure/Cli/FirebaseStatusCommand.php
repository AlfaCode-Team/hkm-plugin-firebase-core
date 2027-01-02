<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Cli;

use AlfacodeTeam\PhpIoCli\AbstractCommand;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use Plugins\FirebaseCore\API\Contracts\FirebaseAppContract;
use Plugins\FirebaseCore\API\FirebaseCore;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\Exceptions\FirebaseException;
use Plugins\FirebaseCore\Domain\ValueObjects\EmulatorTarget;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Infrastructure\FirebaseApp;

/**
 * `firebase:status` — say which credential won, and prove it still works.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY THIS EXISTS
 * ────────────────────────────────────────────────────────────────────────────
 * `FirebaseApp` has carried `describe()` and `credentialTrace()` since 1.0.0 and
 * nothing exposed either. The ADC chain has six steps — explicit credential,
 * GOOGLE_APPLICATION_CREDENTIALS, the gcloud file, Workload Identity
 * Federation, the metadata server, the emulator — and "which one won?" was
 * answerable only by writing PHP. That is the wrong place to put the question,
 * because every one of this plugin's failure modes looks identical from the
 * outside: a 401 or a 403 from a Google API, hours after deploy.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY IT MINTS A REAL TOKEN
 * ────────────────────────────────────────────────────────────────────────────
 * Resolving a credential proves a file parsed. It does NOT prove the key is
 * still active, that the clock is close enough for the JWT-bearer exchange, or
 * that the service account was not deleted last week — and each of those is
 * silent until something fails in production. So the command performs the
 * token exchange against Google, which is the same work the first real request
 * would do. One round trip, no writes, nothing delivered to anybody.
 *
 * Under an emulator there is no exchange to perform: the token is the literal
 * string `owner`, so that step reports what it did instead of pretending.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * IT BUILDS THE APP RATHER THAN RECEIVING ONE
 * ────────────────────────────────────────────────────────────────────────────
 * A resolved app cannot be injected here, because a credential that cannot be
 * resolved is this command's most important output. Receiving `?FirebaseApp`
 * and getting null would collapse "firebase.core is absent", "the key file is
 * malformed" and "the metadata server timed out" into one blank. So the
 * command builds it, catches `CredentialException` and prints the trace the
 * resolver assembled — which names every step and why each one declined.
 *
 * No secret is printed. {@see FirebaseApp::describe()} reports shapes and
 * identities; the signing email is an identity, not a credential.
 */
final class FirebaseStatusCommand extends AbstractCommand
{
    public function __construct(
        // Null only when hkm-plugin-http-client is absent, which is a boot
        // failure elsewhere — reported here rather than fatalling.
        private readonly ?HttpClientPort $http = null,
        private readonly ?CachePort $cache = null,
        private readonly ?ClockPort $clock = null,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->name        = 'firebase:status';
        $this->description = 'Show which Firebase credential is in use and authenticate against Google';

        $this->addOption(
            'offline',
            '',
            'Resolve and describe the credential, but do not exchange it for an access token',
        );
    }

    protected function handle(): int
    {
        $this->section('Firebase');

        if (!$this->http instanceof HttpClientPort) {
            $this->error(
                'No HttpClientPort is bound, so no credential can be resolved. firebase.core '
                . 'requires the http.client domain — install hkm-plugin-http-client.',
            );

            return self::FAILURE;
        }

        try {
            $app = FirebaseCore::fromEnvironment($this->http, $this->cache, $this->clock);
        } catch (CredentialException $e) {
            // CredentialException covers two cases that must not be conflated:
            // no usable credential, and the emulator guard refusing to boot
            // because APP_ENV is production with an emulator variable set. The
            // headline stays neutral and the message says which — it already
            // carries the full ADC trace, one line per step with the reason it
            // declined, which is the whole point of printing it.
            $this->error('Firebase could not be initialised.');
            $this->newLine();
            $this->muted($e->getMessage());

            return self::FAILURE;
        }

        $this->describe($app);
        $this->warnAboutEmulators($app);

        if ($this->hasOption('offline')) {
            $this->newLine();
            $this->muted('--offline: the credential was not exchanged for an access token.');

            return self::SUCCESS;
        }

        return $this->proveTheCredential($app);
    }

    /** Identity and wiring, as the app itself reports them. */
    private function describe(FirebaseAppContract $app): void
    {
        $this->info($app->describe());

        $project = $app->project();

        $this->muted(str_pad('project', 16) . ': ' . ($project->id === '' ? '(none)' : $project->id));
        $this->muted(str_pad('project number', 16) . ': ' . ($project->hasNumber() ? $project->number : '(unset — App Check unavailable)'));

        if ($project->tenantId !== null) {
            $this->muted(str_pad('tenant', 16) . ': ' . $project->tenantId);
        }

        $signer = $app->signer();

        $this->muted(str_pad('signing as', 16) . ': ' . $signer->signingEmail());
        $this->muted(str_pad('signing', 16) . ': ' . ($signer->signsLocally()
            ? 'locally, with the private key'
            : 'remotely, through IAM signBlob'));

        // Only the real app records a trace; a project may bind its own
        // FirebaseAppContract, and the contract deliberately does not carry
        // this — adding a method to a published contract would break every
        // such binding.
        if ($app instanceof FirebaseApp) {
            $this->newLine();
            $this->section('Credential chain');
            $this->muted($app->credentialTrace());
        }
    }

    /**
     * Emulator variables that are set, and the one that promises more than it
     * delivers.
     */
    private function warnAboutEmulators(FirebaseAppContract $app): void
    {
        if (!$app->isEmulated()) {
            return;
        }

        $this->newLine();
        $this->section('Emulators');

        foreach (EmulatorTarget::cases() as $target) {
            $host = $app->emulatorHost($target);

            if ($host === null) {
                continue;
            }

            $this->muted(str_pad($target->label(), 24) . ': ' . $host);
        }

        if ($app->emulatorHost(EmulatorTarget::Auth) === null) {
            return;
        }

        // The gap worth stating out loud: this variable routes Auth endpoints
        // at the emulator, and sign-in still cannot work, because the emulator
        // mints alg:none tokens and the verifier refuses unsigned tokens in
        // every configuration. Nothing else reports this, and the symptom —
        // every emulator token rejected — reads as a broken verifier.
        $this->newLine();
        $this->warning(
            'FIREBASE_AUTH_EMULATOR_HOST is set, but Firebase SIGN-IN cannot be exercised '
            . 'against the Auth emulator. The emulator issues unsigned (alg:none) tokens and '
            . 'the verifier refuses those in every configuration, so hkm-plugin-auth\'s '
            . 'FirebaseAuthLayer will reject every token the emulator mints. Emulated '
            . 'Firestore, Realtime Database and Storage are unaffected.',
        );
    }

    /** The token exchange: the only step that proves the credential is live. */
    private function proveTheCredential(FirebaseAppContract $app): int
    {
        $this->newLine();
        $this->section('Access token');

        if ($app->isEmulated()) {
            $this->muted(
                'Skipped: an emulator accepts the literal token "' . EmulatorTarget::OWNER_TOKEN
                . '", so there is no exchange to perform and nothing this step could prove.',
            );

            return self::SUCCESS;
        }

        try {
            // `firebase` is the broadest scope this plugin's own products need
            // and the narrowest that proves the exchange: cloud-platform would
            // mint a token good for every API in the project, which is a worse
            // thing to put in a cache during a status check.
            $token = $app->tokens()->token(Scope::set(Scope::Firebase));
        } catch (FirebaseException $e) {
            $this->error('The credential resolved but could not be exchanged for an access token.');
            $this->newLine();
            $this->muted($e->getMessage());

            return self::FAILURE;
        }

        $this->success(\sprintf(
            'Exchanged for an access token (%d characters), so the key is active, the clock is '
            . 'close enough and the service account still exists.',
            \strlen($token),
        ));

        $this->muted($app->tokens()->isShared()
            ? 'Cached through the CachePort, so other processes share this token.'
            : 'Held in this process only — no CachePort is bound, so every process exchanges its own.');

        return self::SUCCESS;
    }
}
