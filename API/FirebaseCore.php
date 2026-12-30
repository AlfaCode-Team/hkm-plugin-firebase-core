<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\API;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use Plugins\FirebaseCore\API\Contracts\FirebaseAppContract;
use Plugins\FirebaseCore\Infrastructure\FirebaseApp;

/**
 * Builds a Firebase app where there is no module container to resolve one from.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE PROBLEM THIS EXISTS FOR, WHICH IS NOT OBVIOUS
 * ────────────────────────────────────────────────────────────────────────────
 * `Provider::register()` binds `FirebaseAppContract` into the request-scoped
 * `ModuleContainer`, which is correct and is what the kernel's own rules
 * require of anything holding infrastructure.
 *
 * `CliPipeline::container()` returns the **CoreContainer**. Module bindings are
 * not in it. So a plugin registering a command inside `$cli->defer()` — which is
 * where every command that needs dependencies has to be built, because
 * `DeclaredCommands` skips any command whose constructor takes parameters —
 * cannot resolve `FirebaseAppContract` at all. `$core->has(...)` is simply
 * false, and a plugin that treats that as "Firebase is not installed" degrades
 * silently: `hkm-plugin-push` would have lost its entire FCM path from
 * `push:send`, `push:drain` and `push:status`, reporting "FCM is not
 * configured" on a correctly configured deployment.
 *
 * That is a quiet failure in the worst place — the CLI is where an operator
 * goes to *diagnose* a delivery problem.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY A PUBLISHED FACTORY RATHER THAN AN IMPORT
 * ────────────────────────────────────────────────────────────────────────────
 * A consuming plugin could reach for `Infrastructure\FirebaseApp::boot()`
 * directly. It must not: the kernel's access rules forbid importing another
 * module's internal classes, and `FirebaseApp` is one. If the wiring order in
 * `boot()` ever changes, every plugin that copied it breaks at the same time
 * and in the same undiagnosable way.
 *
 * So this is the seam, it lives in `API/`, and it is the only supported way to
 * construct an app outside a module container.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * USE IT ONLY WHERE THERE IS NO CONTAINER
 * ────────────────────────────────────────────────────────────────────────────
 * Inside a request or a job, resolve `FirebaseAppContract` from the
 * `ModuleContainer` as normal. An app built here is NOT the one the container
 * holds: it resolves its own credential and keeps its own in-process token
 * memo. Both share the `CachePort` layer, so the duplication costs a cache read
 * rather than a token exchange — but two apps in one request is still two
 * credential resolutions, and on a laptop that means statting the gcloud file
 * twice.
 */
final class FirebaseCore
{
    private function __construct() {}

    /**
     * An app configured from the environment, with no container involved.
     *
     * Reads the same variables `Provider::register()` does, so a CLI command
     * and an HTTP request see the same project and the same credential.
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\CredentialException no usable credential
     */
    public static function fromEnvironment(
        HttpClientPort $http,
        ?CachePort $cache = null,
        ?ClockPort $clock = null,
    ): FirebaseAppContract {
        $tenantId = self::read('FIREBASE_TENANT_ID');

        return FirebaseApp::boot(
            http:           $http,
            credentials:    self::read('FIREBASE_CREDENTIALS'),
            projectId:      self::read('FIREBASE_PROJECT_ID'),
            projectNumber:  self::read('FIREBASE_PROJECT_NUMBER'),
            tenantId:       $tenantId === '' ? null : $tenantId,
            cache:          $cache,
            clock:          $clock,
            timeout:        (int) (self::read('FIREBASE_TIMEOUT') ?: 15),
            connectTimeout: (int) (self::read('FIREBASE_CONNECT_TIMEOUT') ?: 5),
            // Defaulting to production when APP_ENV is unset is the safe
            // direction: an unset environment that also has an emulator
            // variable set fails to boot rather than quietly trusting it.
            appEnv:         self::read('APP_ENV') ?: 'production',
        );
    }

    /**
     * An app for an explicit credential, with no container involved.
     *
     * For a plugin that carries its own Firebase credential separate from the
     * project's — `hkm-plugin-push` honours `PUSH_FCM_CREDENTIALS` this way, so
     * that an existing 1.x deployment keeps sending as the service account it
     * always did.
     *
     * @param string $credentials inline service-account JSON, or a path to it
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\CredentialException
     */
    public static function forCredential(
        HttpClientPort $http,
        string $credentials,
        string $projectId = '',
        ?CachePort $cache = null,
        ?ClockPort $clock = null,
    ): FirebaseAppContract {
        return FirebaseApp::boot(
            http:        $http,
            credentials: $credentials,
            projectId:   $projectId,
            cache:       $cache,
            clock:       $clock,
            appEnv:      self::read('APP_ENV') ?: 'production',
        );
    }

    /**
     * One environment value, trimmed, '' when absent.
     *
     * Guarded on `function_exists` for the same reason
     * `CredentialResolver::env()` is: a unit test constructing this class by
     * hand has no kernel bootstrap, so `env()` may genuinely be undefined, and
     * a fatal there reads as a broken plugin rather than a bare harness.
     *
     * `$_ENV` first and never `putenv()`, matching the kernel: `getenv()`
     * misses every value the kernel's own dotenv loader wrote.
     */
    private static function read(string $key): string
    {
        $value = \function_exists('env')
            ? env($key, '')
            : ($_ENV[$key] ?? $_SERVER[$key] ?? '');

        return is_scalar($value) ? trim((string) $value) : '';
    }
}
