<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Credentials;

use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;

/**
 * The Application Default Credentials chain.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE ORDER, AND WHY EACH STEP IS WHERE IT IS
 * ────────────────────────────────────────────────────────────────────────────
 *   1. `FIREBASE_CREDENTIALS` — this plugin's own, inline JSON or a path.
 *      First because an explicit setting must always win: an operator who sets
 *      it and is served something else has no way to tell.
 *   2. `GOOGLE_APPLICATION_CREDENTIALS` — Google's standard variable, a path.
 *      Honoured so that tooling which already sets it keeps working.
 *   3. `~/.config/gcloud/application_default_credentials.json` — a developer's
 *      laptop.
 *   4. The metadata server — Cloud Run, GCE, GKE, App Engine.
 *
 * Steps 3 and 4 are in that order on purpose, and it is the opposite of what
 * looks right. The metadata server is more "production", so putting it first
 * seems safer. But a developer who has run `gcloud auth application-default
 * login` AND is working inside a Cloud Shell or a GCE dev box has both, and
 * silently preferring the instance's identity over the one they explicitly
 * logged in with is surprising in the direction that matters: it uses an
 * identity they did not choose, with permissions they did not check.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * A FAILURE REPORTS EVERY STEP THAT WAS TRIED
 * ────────────────────────────────────────────────────────────────────────────
 * `beste/firebase-php` fails this case with "Unable to create an API client
 * without credentials". That is true and it is the least useful possible
 * message: it does not say that GOOGLE_APPLICATION_CREDENTIALS was set and
 * pointed at a path that does not exist, which is the actual cause most of the
 * time. {@see self::resolve()} accumulates what each step found and puts all of
 * it in the exception.
 */
final class CredentialResolver
{
    public const EXPLICIT_ENV = 'FIREBASE_CREDENTIALS';
    public const GOOGLE_ENV   = 'GOOGLE_APPLICATION_CREDENTIALS';

    /** @var list<string> what each step found, for the failure message */
    private array $trace = [];

    /**
     * @param list<string> $emulated the emulator variables in force, if any.
     *                               Passed in rather than read here so that
     *                               FirebaseApp stays the single place that
     *                               decides what counts as emulated — and so
     *                               that the production guard in
     *                               FirebaseApp::guardEmulators() has already
     *                               run before any of this.
     */
    public function __construct(
        private readonly FirebaseTransportContract $transport,
        private readonly string $projectIdOverride = '',
        private readonly array $emulated = [],
    ) {}

    /**
     * Walk the chain and return the first credential that resolves.
     *
     * @param string $explicit inline JSON or a path, overriding the env lookup.
     *                         Pass the configured value; '' falls through.
     *
     * @throws CredentialException when no step yields one
     */
    public function resolve(string $explicit = ''): CredentialSource
    {
        $this->trace = [];

        // ── 1. Explicit ─────────────────────────────────────────────────────
        if (trim($explicit) !== '') {
            // No try/catch: an explicit credential that is malformed is a
            // configuration error to report, not a step to fall past. Falling
            // through here is how a deployment ends up silently running on a
            // developer's laptop credential.
            return $this->record(
                ServiceAccountKey::parse($explicit, $this->transport, $this->projectIdOverride),
                self::EXPLICIT_ENV,
            );
        }

        $this->trace[] = self::EXPLICIT_ENV . ' is not set';

        // ── 2. Google's standard variable ───────────────────────────────────
        $googlePath = self::env(self::GOOGLE_ENV);

        if ($googlePath !== null) {
            if (!is_file($googlePath)) {
                // Again no fall-through: the variable is set, so somebody meant
                // it, and a missing file there is the single most common ADC
                // failure. Reporting it beats reporting "no credentials".
                throw new CredentialException(\sprintf(
                    '%s is set to "%s", and no file exists there. A relative path is resolved '
                    . 'against the process working directory, which under PHP-FPM is not the '
                    . 'project root — use an absolute path.',
                    self::GOOGLE_ENV,
                    $googlePath,
                ), 'credential.resolve', ['path' => $googlePath]);
            }

            return $this->record($this->fromFile($googlePath), self::GOOGLE_ENV);
        }

        $this->trace[] = self::GOOGLE_ENV . ' is not set';

        // ── 3. The gcloud well-known file ───────────────────────────────────
        $wellKnown = AuthorizedUser::wellKnownPath();

        if ($wellKnown !== null) {
            try {
                return $this->record($this->fromFile($wellKnown), 'gcloud');
            } catch (CredentialException $e) {
                // This one DOES fall through: the file exists because the
                // developer once ran gcloud, which is not a statement that this
                // application should use it. A stale or truncated one should
                // not stop a metadata credential being found.
                $this->trace[] = \sprintf('gcloud file at %s is unusable (%s)', $wellKnown, $e->getMessage());
            }
        } else {
            $this->trace[] = 'no gcloud application_default_credentials.json';
        }

        // ── 4. The metadata server ──────────────────────────────────────────
        $metadata = new MetadataServer($this->transport);

        if ($metadata->isAvailable()) {
            return $this->record($metadata, 'metadata server');
        }

        $this->trace[] = 'no Google Cloud metadata server answering';

        // ── 5. The emulator suite, and only if one is configured ────────────
        //
        // LAST on purpose. A developer with both a real credential and an
        // emulator keeps the real one: they are usually emulating one product
        // and using another for real, and the transport decides per request
        // which token a URL gets. Putting this step first would silently
        // downgrade every call on such a machine to `owner`, and the ones
        // aimed at production would come back 401.
        //
        // Reached only when nothing else resolved, which is exactly the setup
        // the emulators exist for: a laptop with no key file and no gcloud
        // login. Before this step that machine got a CredentialException
        // listing five credential types, none of which was the answer.
        if ($this->emulated !== []) {
            $projectId = $this->projectIdOverride;

            if ($projectId === '') {
                // An emulator still needs a project id to build document and
                // user paths. It need not exist in Google Cloud — any value
                // does — but it cannot be guessed, and a wrong one fails later
                // as a 404 on the path rather than here as a missing setting.
                throw new CredentialException(\sprintf(
                    'The emulator suite is configured (%s) and no credential was found, which is '
                    . 'the normal local setup — but FIREBASE_PROJECT_ID is not set. An emulator '
                    . 'still needs a project id to build paths with. Any value will do and it '
                    . 'does not have to exist in Google Cloud; `demo-local` is conventional, and '
                    . 'a project id beginning `demo-` is the one case the emulators guarantee '
                    . 'will never reach a real project.',
                    implode(', ', $this->emulated),
                ), 'credential.resolve', ['emulated' => $this->emulated]);
            }

            return $this->record(
                new EmulatorCredential($projectId, $this->emulated),
                'emulator suite',
            );
        }

        throw new CredentialException(
            "No Firebase credential could be found. Each step was tried:\n  - "
            . implode("\n  - ", $this->trace)
            . "\n\nSet " . self::EXPLICIT_ENV . ' to the service-account JSON from the Firebase '
            . 'console (Project settings → Service accounts → Generate new private key), or to a '
            . 'path to that file. On Google Cloud, attach a service account to the runtime '
            . 'instead and no credential is needed here at all.',
            'credential.resolve',
            ['tried' => $this->trace],
        );
    }

    /**
     * Build whichever source an ADC JSON object describes.
     *
     * Public because `impersonated_service_account` nests one of these as its
     * `source_credentials`, and that nesting may be arbitrarily deep.
     *
     * @param array<mixed> $decoded
     *
     * @throws CredentialException
     */
    public function fromArray(array $decoded): CredentialSource
    {
        $type = (string) ($decoded['type'] ?? '');

        return match ($type) {
            'service_account' => ServiceAccountKey::fromArray(
                $decoded,
                $this->transport,
                $this->projectIdOverride,
            ),
            'authorized_user' => AuthorizedUser::fromArray($decoded, $this->transport),
            'impersonated_service_account' => ImpersonatedServiceAccount::fromArray(
                $decoded,
                $this->transport,
                $this,
            ),
            'external_account' => ExternalAccount::fromArray($decoded, $this->transport),
            default => throw new CredentialException(\sprintf(
                'Unknown credential type "%s". This plugin understands service_account, '
                . 'authorized_user, impersonated_service_account and external_account. A Web API '
                . 'key or a google-services.json is a CLIENT configuration and is not a server '
                . 'credential — it cannot authenticate the Admin APIs.',
                $type === '' ? '(absent)' : $type,
            ), 'credential.parse', ['type' => $type]),
        };
    }

    /** What the chain did last time, for `describe()`. @return list<string> */
    public function trace(): array
    {
        return $this->trace;
    }

    /**
     * @throws CredentialException
     */
    private function fromFile(string $path): CredentialSource
    {
        if (!is_readable($path)) {
            throw new CredentialException(\sprintf(
                'The credential file at "%s" exists but is not readable by this process.',
                $path,
            ), 'credential.parse', ['path' => $path]);
        }

        $contents = file_get_contents($path);

        if ($contents === false) {
            throw new CredentialException(
                \sprintf('The credential file at "%s" could not be read.', $path),
                'credential.parse',
                ['path' => $path],
            );
        }

        /** @var mixed $decoded */
        $decoded = json_decode($contents, true);

        if (!\is_array($decoded)) {
            throw new CredentialException(
                \sprintf('The credential file at "%s" is not JSON.', $path),
                'credential.parse',
                ['path' => $path],
            );
        }

        return $this->fromArray($decoded);
    }

    private function record(CredentialSource $source, string $via): CredentialSource
    {
        $this->trace[] = \sprintf('%s: %s', $via, $source->describe());

        return $source;
    }

    /**
     * Read an environment value through the kernel helper.
     *
     * `env()` and never `getenv()`: `$_ENV` is the kernel's source of truth and
     * `putenv()` is never called, so `getenv()` misses every value that came
     * from the .env cascade. The function_exists guard is for a unit test
     * running without the kernel bootstrapped.
     */
    private static function env(string $key): ?string
    {
        $value = \function_exists('env') ? env($key) : ($_ENV[$key] ?? null);

        if (!\is_string($value)) {
            return null;
        }

        $value = trim($value);

        return $value === '' ? null : $value;
    }
}
