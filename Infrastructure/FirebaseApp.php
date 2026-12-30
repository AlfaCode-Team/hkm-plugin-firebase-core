<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use Plugins\FirebaseCore\API\Contracts\FirebaseAppContract;
use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\API\Contracts\GoogleSignerContract;
use Plugins\FirebaseCore\API\Contracts\GoogleTokenContract;
use Plugins\FirebaseCore\API\Contracts\TokenVerifierContract;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\ValueObjects\EmulatorTarget;
use Plugins\FirebaseCore\Domain\ValueObjects\Project;
use Plugins\FirebaseCore\Infrastructure\Credentials\CredentialResolver;
use Plugins\FirebaseCore\Infrastructure\Credentials\CredentialSource;
use Plugins\FirebaseCore\Infrastructure\Credentials\MetadataServer;
use Plugins\FirebaseCore\Infrastructure\Jwt\PublicKeys;
use Plugins\FirebaseCore\Infrastructure\Token\IamSigner;
use Plugins\FirebaseCore\Infrastructure\Token\LocalKeySigner;
use Plugins\FirebaseCore\Infrastructure\Token\ScopedAccessToken;
use Plugins\FirebaseCore\Infrastructure\Transport\GoogleTransport;
use Plugins\FirebaseCore\Infrastructure\Verification\FirebaseTokenVerifier;

/**
 * The assembled core: one project, one credential, one token cache.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WIRING ORDER MATTERS AND IS DONE ONCE, HERE
 * ────────────────────────────────────────────────────────────────────────────
 * {@see self::boot()} resolves the bootstrap knot described on
 * {@see GoogleTransport}: build the transport, build the token minter on top of
 * it, then hand the minter back to the transport. Doing that in a Provider
 * closure, or in each product plugin, is how two half-wired transports come to
 * exist in one process.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE SIGNER IS CHOSEN BY WHAT THE CREDENTIAL ACTUALLY HOLDS
 * ────────────────────────────────────────────────────────────────────────────
 * A key file signs locally. Everything else signs through the IAM Credentials
 * API. The choice is made once, at boot, rather than per call — so a consumer
 * can ask {@see GoogleSignerContract::signsLocally()} and decide whether signing
 * in a loop is reasonable before it starts.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * EMULATORS ARE REFUSED IN PRODUCTION
 * ────────────────────────────────────────────────────────────────────────────
 * An emulator takes the literal bearer token `owner` and verifies nothing, over
 * plain HTTP, at a host the environment chooses. One of these variables
 * surviving into a production deployment is a complete authentication bypass
 * pointed at an attacker-chosen host — and nothing about the running system
 * looks wrong, because the emulator answers happily.
 *
 * So boot FAILS when APP_ENV is production and any emulator variable is set.
 * That is a deliberate refusal to start rather than a warning in a log nobody
 * reads.
 */
final class FirebaseApp implements FirebaseAppContract
{
    private function __construct(
        private readonly Project $project,
        private readonly CredentialSource $credential,
        private readonly GoogleTransport $transport,
        private readonly ScopedAccessToken $tokens,
        private readonly GoogleSignerContract $signer,
        private readonly TokenVerifierContract $verifier,
        /** @var array<string, string> emulator variable => host:port */
        private readonly array $emulators,
        private readonly HttpClientPort $http,
        private readonly ?CachePort $cache,
        private readonly ?ClockPort $clock,
        private readonly int $timeout,
        private readonly string $credentialTrace,
    ) {}

    /**
     * Resolve a credential and wire everything on top of it.
     *
     * @param string  $credentials   inline service-account JSON or a path; '' walks the ADC chain
     * @param string  $projectId     overrides the credential's own project id
     * @param string  $projectNumber the numeric project number, for App Check
     * @param ?string $tenantId      an Identity Platform tenant
     * @param string  $appEnv        the kernel environment, for the emulator guard
     *
     * @throws CredentialException
     */
    public static function boot(
        HttpClientPort $http,
        string $credentials = '',
        string $projectId = '',
        string $projectNumber = '',
        ?string $tenantId = null,
        ?CachePort $cache = null,
        ?ClockPort $clock = null,
        int $timeout = 15,
        int $connectTimeout = 5,
        string $appEnv = 'production',
    ): self {
        $emulators = self::readEmulators();

        self::guardEmulators($emulators, $appEnv);

        // ── 1. The transport, not yet authenticated ─────────────────────────
        $transport = new GoogleTransport($http, $timeout, $connectTimeout);

        // ── 2. The credential ───────────────────────────────────────────────
        // The emulator variables go in so the chain can end in an
        // EmulatorCredential rather than a CredentialException on the one setup
        // the emulators exist for: a laptop with no key and no gcloud login.
        $resolver   = new CredentialResolver($transport, $projectId, array_keys($emulators));
        $credential = $resolver->resolve($credentials);

        // ── 3. The token minter, and the knot tied ──────────────────────────
        $tokens = new ScopedAccessToken($credential, $cache, $clock);

        $transport->authenticatedBy($tokens);

        // ── 4. The project ──────────────────────────────────────────────────
        // An explicit id wins; then the credential's own; then, on Google Cloud,
        // the metadata server's. The last matters because a metadata credential
        // knows its project but only through a separate request.
        $resolvedId = $projectId !== '' ? $projectId : $credential->projectId();

        if ($resolvedId === '' && $credential instanceof MetadataServer) {
            $resolvedId = $credential->projectId();
        }

        if ($resolvedId === '') {
            throw new CredentialException(\sprintf(
                'No Firebase project id. The credential in use (%s) does not carry one — a '
                . 'gcloud user credential never does — so FIREBASE_PROJECT_ID must be set. It is '
                . 'the id in the Firebase console URL, not the display name.',
                $credential->describe(),
            ), 'project.resolve');
        }

        $project = Project::of($resolvedId, $projectNumber, $tenantId);

        // ── 5. Signing: local when there is a key, IAM otherwise ────────────
        $signer = LocalKeySigner::isPossibleFor($credential)
            ? new LocalKeySigner($credential)
            : new IamSigner($credential->signingEmail(), $transport);

        // ── 6. Verification ─────────────────────────────────────────────────
        $verifier = new FirebaseTokenVerifier(
            $project,
            new PublicKeys($transport, $cache),
            $transport,
            $clock,
        );

        return new self(
            $project,
            $credential,
            $transport,
            $tokens,
            $signer,
            $verifier,
            $emulators,
            $http,
            $cache,
            $clock,
            $timeout,
            implode('; ', $resolver->trace()),
        );
    }

    public function project(): Project
    {
        return $this->project;
    }

    public function tokens(): GoogleTokenContract
    {
        return $this->tokens;
    }

    public function signer(): GoogleSignerContract
    {
        return $this->signer;
    }

    public function verifier(): TokenVerifierContract
    {
        return $this->verifier;
    }

    public function transport(): FirebaseTransportContract
    {
        return $this->transport;
    }

    public function endpoint(string $productionHost, ?EmulatorTarget $emulator = null): string
    {
        if ($emulator !== null) {
            $host = $this->emulatorHost($emulator);

            if ($host !== null) {
                // Plain HTTP: no emulator serves TLS, and https:// against one
                // fails with a TLS error that reads like a certificate problem.
                return 'http://' . $host;
            }
        }

        return 'https://' . $productionHost;
    }

    public function emulatorHost(EmulatorTarget $target): ?string
    {
        return $this->emulators[$target->value] ?? null;
    }

    public function isEmulated(): bool
    {
        return $this->emulators !== [];
    }

    public function forProject(string $credentials, ?string $projectNumber = null): self
    {
        // A whole new instance: new credential, new transport, new token cache
        // key. Mutating this one would leak one tenant's token into another's
        // request under a Swoole worker, which for a per-tenant-project
        // deployment means serving one tenant's data to another.
        return self::boot(
            http:           $this->http,
            credentials:    $credentials,
            projectNumber:  $projectNumber ?? '',
            cache:          $this->cache,
            clock:          $this->clock,
            timeout:        $this->timeout,
            // The guard already passed for this process; re-running it against
            // the same environment can only reach the same answer.
            appEnv:         $this->isEmulated() ? 'local' : 'production',
        );
    }

    public function forTenant(?string $tenantId): self
    {
        $project = $this->project->withTenant($tenantId);

        return new self(
            $project,
            $this->credential,
            $this->transport,
            // The credential and therefore the scopes are unchanged, so the
            // token cache is shared deliberately: an Identity Platform tenant is
            // a partition WITHIN one project, and minting per tenant would be
            // one exchange per tenant for identical tokens.
            $this->tokens,
            $this->signer,
            // The verifier is rebuilt: its expected audience and issuer are
            // derived from the project, and a tenant-scoped verifier must
            // refuse tokens from the default pool.
            new FirebaseTokenVerifier(
                $project,
                new PublicKeys($this->transport, $this->cache),
                $this->transport,
                $this->clock,
            ),
            $this->emulators,
            $this->http,
            $this->cache,
            $this->clock,
            $this->timeout,
            $this->credentialTrace,
        );
    }

    public function describe(): string
    {
        $parts = [
            \sprintf('project %s', $this->project->id),
            $this->credential->describe(),
            $this->tokens->isShared() ? 'tokens shared' : 'tokens per-process',
            $this->signer->signsLocally() ? 'signs locally' : 'signs via IAM',
        ];

        if (!$this->project->hasNumber()) {
            $parts[] = 'no project number (App Check unavailable)';
        }

        if ($this->project->tenantId !== null) {
            $parts[] = 'tenant ' . $this->project->tenantId;
        }

        foreach ($this->emulators as $variable => $host) {
            $target = EmulatorTarget::tryFrom($variable);

            $parts[] = \sprintf(
                '%s EMULATED at %s',
                $target?->label() ?? $variable,
                $host,
            );
        }

        return 'Firebase: ' . implode(', ', $parts);
    }

    /** Which credential won the ADC race, and what each step found. */
    public function credentialTrace(): string
    {
        return $this->credentialTrace;
    }

    /**
     * Every emulator variable that is set.
     *
     * @return array<string, string>
     */
    private static function readEmulators(): array
    {
        $found = [];

        foreach (EmulatorTarget::cases() as $target) {
            $value = \function_exists('env')
                ? env($target->value)
                : ($_ENV[$target->value] ?? null);

            if (!\is_string($value)) {
                continue;
            }

            $value = trim($value);

            if ($value === '') {
                continue;
            }

            // Strip a scheme if one was pasted in. The variables are documented
            // as `host:port` and the emulator tooling sets them that way, but a
            // hand-set `http://localhost:8080` is common and produces a URL of
            // `http://http://localhost:8080`, whose connect error names a host
            // of "http".
            $found[$target->value] = preg_replace('#^https?://#i', '', $value) ?? $value;
        }

        return $found;
    }

    /**
     * @param array<string, string> $emulators
     *
     * @throws CredentialException
     */
    private static function guardEmulators(array $emulators, string $appEnv): void
    {
        if ($emulators === [] || !\in_array(strtolower($appEnv), ['production', 'prod'], true)) {
            return;
        }

        throw new CredentialException(\sprintf(
            'Refusing to boot: APP_ENV is "%s" and these Firebase emulator variables are set — '
            . '%s. An emulator accepts the literal bearer token "owner", verifies nothing, and '
            . 'speaks plain HTTP to whatever host the variable names. Left set in production that '
            . 'is a complete authentication bypass aimed at an attacker-chosen host, and nothing '
            . 'about the running system looks wrong because the emulator answers normally. Unset '
            . 'them, or set APP_ENV to local/testing.',
            $appEnv,
            implode(', ', array_map(
                static fn(string $k, string $v): string => $k . '=' . $v,
                array_keys($emulators),
                $emulators,
            )),
        ), 'boot.emulator-guard', ['emulators' => array_keys($emulators)]);
    }
}
