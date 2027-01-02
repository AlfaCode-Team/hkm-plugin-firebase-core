<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore;

use AlfacodeTeam\PhpServicePlatform\Kernel\Container\ModuleContainer;
use AlfacodeTeam\PhpServicePlatform\Kernel\Contracts\ModuleContract;
use AlfacodeTeam\PhpServicePlatform\Kernel\Events\EventBus;
use AlfacodeTeam\PhpServicePlatform\Kernel\Pipelines\Cli\CliPipeline;
use AlfacodeTeam\PhpServicePlatform\Kernel\Pipelines\Http\HttpPipeline;
use AlfacodeTeam\PhpServicePlatform\Kernel\Pipelines\Worker\WorkerPipeline;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use Plugins\FirebaseCore\API\Contracts\AuthTokenContract;
use Plugins\FirebaseCore\API\Contracts\FirebaseAppContract;
use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\API\Contracts\GoogleSignerContract;
use Plugins\FirebaseCore\API\Contracts\GoogleTokenContract;
use Plugins\FirebaseCore\API\Contracts\TokenVerifierContract;
use Plugins\FirebaseCore\Infrastructure\FirebaseApp;

/**
 * Wires the Firebase core into a request.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT GETS BOUND, AND WHY FIVE BINDINGS RATHER THAN ONE
 * ────────────────────────────────────────────────────────────────────────────
 * `FirebaseAppContract` is the real binding and the one a product plugin should
 * resolve. The other four are conveniences pointing INTO it, so that a plugin
 * needing only token verification — a security layer, say — can inject
 * `TokenVerifierContract` and depend on nothing else. They are the same
 * objects, resolved from the same app, so there is one credential and one token
 * cache however many of them a request resolves.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE APP IS BUILT LAZILY AND ONCE PER REQUEST
 * ────────────────────────────────────────────────────────────────────────────
 * Lazily, because `boot()` resolves a credential, and on a laptop that may
 * stat a gcloud file and probe a metadata server — work no request that never
 * touches Firebase should pay for. The closure means a route that does not use
 * Firebase pays nothing, which is the kernel's own gated-demand principle
 * applied inside a module.
 *
 * Once per request, because the kernel's rule for anything holding
 * infrastructure is that it binds into the request-scoped `ModuleContainer` and
 * never into `CoreContainer`, and never a static. A token cached on a static
 * here would be served to the next tenant's request in a Swoole worker — which,
 * for a deployment with one Firebase project per tenant, means one tenant's
 * data served from another's credential.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * IT BINDS PUBLICLY, NOT bindInternal()
 * ────────────────────────────────────────────────────────────────────────────
 * `bindInternal()` is module-private and throws `ScopeViolationException`
 * cross-scope. These contracts exist precisely to be resolved by OTHER modules
 * that declare `firebase.core` in their `requires[]`, so they are bound with
 * `bind()`. That is what makes `requires: ["firebase.core"]` work.
 */
final class Provider implements ModuleContract
{
    public function solves(): string
    {
        return 'firebase.core';
    }

    /**
     * @return list<string>
     */
    public function requires(): array
    {
        // Ports (HttpClientPort, CachePort, ClockPort) resolve through the
        // CoreContainer and are deliberately NOT listed: requires[] names module
        // DOMAINS only, and an unknown domain fails the boot. `http.client` is
        // listed because hkm-plugin-http-client is the module that provides the
        // port, and without it there is no outbound HTTP at all.
        return ['http.client'];
    }

    /**
     * @return list<string>
     */
    public function exposes(): array
    {
        return [
            FirebaseAppContract::class,
            FirebaseTransportContract::class,
            GoogleTokenContract::class,
            GoogleSignerContract::class,
            TokenVerifierContract::class,
            AuthTokenContract::class,
        ];
    }

    public function register(ModuleContainer $container): void
    {
        // A project may bind its own implementation in app.php — for a fake in
        // a test suite, or to hand every tenant a pre-resolved app. Honour it
        // rather than overwriting, which is the convention the storage and
        // firestore plugins already follow.
        if (!$container->has(FirebaseAppContract::class)) {
            // singleton(), not bind(): "once per request" above is a promise
            // this file did not keep until 1.2.0. bind() defaults to
            // shared: false, so a request injecting FirebaseAppContract AND
            // TokenVerifierContract resolved TWO apps — two credential
            // resolutions and two in-process token memos. On a keyless runtime
            // that is two metadata-server round trips on every request.
            $container->singleton(FirebaseAppContract::class, static function ($c): FirebaseAppContract {
                /** @var HttpClientPort $http */
                $http = $c->make(HttpClientPort::class);

                $cache = null;

                if ($c->has(CachePort::class)) {
                    /** @var CachePort $cache */
                    $cache = $c->make(CachePort::class);
                }

                $clock = null;

                if ($c->has(ClockPort::class)) {
                    /** @var ClockPort $clock */
                    $clock = $c->make(ClockPort::class);
                }

                $tenantId = trim((string) env('FIREBASE_TENANT_ID', ''));

                return FirebaseApp::boot(
                    http:           $http,
                    credentials:    trim((string) env('FIREBASE_CREDENTIALS', '')),
                    projectId:      trim((string) env('FIREBASE_PROJECT_ID', '')),
                    projectNumber:  trim((string) env('FIREBASE_PROJECT_NUMBER', '')),
                    tenantId:       $tenantId === '' ? null : $tenantId,
                    cache:          $cache,
                    clock:          $clock,
                    timeout:        (int) env('FIREBASE_TIMEOUT', 15),
                    connectTimeout: (int) env('FIREBASE_CONNECT_TIMEOUT', 5),
                    // The emulator guard needs to know whether this is
                    // production. Defaulting to 'production' when APP_ENV is
                    // unset is the safe direction: an unset environment that
                    // also has an emulator variable set fails to boot, rather
                    // than quietly trusting the emulator.
                    appEnv:         (string) env('APP_ENV', 'production'),
                );
            });
        }

        // The four conveniences. Each resolves the one app, so a request that
        // injects several still holds one credential and one token cache.
        $container->singleton(
            FirebaseTransportContract::class,
            static fn($c): FirebaseTransportContract => $c->make(FirebaseAppContract::class)->transport(),
        );

        $container->singleton(
            GoogleTokenContract::class,
            static fn($c): GoogleTokenContract => $c->make(FirebaseAppContract::class)->tokens(),
        );

        $container->singleton(
            GoogleSignerContract::class,
            static fn($c): GoogleSignerContract => $c->make(FirebaseAppContract::class)->signer(),
        );

        $container->singleton(
            TokenVerifierContract::class,
            static fn($c): TokenVerifierContract => $c->make(FirebaseAppContract::class)->verifier(),
        );

        // Not a fifth convenience pointing into the app: a separate object
        // built FROM the app's published surface. It deliberately adds nothing
        // to FirebaseAppContract, because a project may bind its own app — for
        // a test fake, or a pre-resolved app per tenant — and a new method on
        // that interface would break every such binding at the next update.
        $container->singleton(
            AuthTokenContract::class,
            static function ($c): AuthTokenContract {
                $clock = null;

                if ($c->has(ClockPort::class)) {
                    /** @var ClockPort $clock */
                    $clock = $c->make(ClockPort::class);
                }

                return new Infrastructure\Auth\FirebaseAuthTokens(
                    $c->make(FirebaseAppContract::class),
                    $clock,
                );
            },
        );
    }

    public function boot(
        HttpPipeline $http,
        CliPipeline $cli,
        WorkerPipeline $worker,
        EventBus $events,
    ): void {
        // No routes, no hooks and no subscriptions: this is infrastructure that
        // other modules resolve, and anything registered on the HTTP pipeline
        // here would run on requests that never touch Firebase.
        //
        // One command, and it MUST be registered here rather than left to the
        // manifest. `DeclaredCommands` skips any command whose constructor
        // takes a parameter — optional ones included — because building it from
        // the CoreContainer would wire it to core bindings rather than the ones
        // a module chose. firebase:status takes three, so relying on the
        // manifest alone leaves `hkm firebase:status` answering "Command not
        // found", which is the same trap hkm-plugin-push fell into.
        //
        // Deferred, because every entry point constructs a CliPipeline — the
        // HTTP one included — so resolving ports here unconditionally would be
        // work an HTTP request pays for and never uses.
        $cli->defer(static function (CliPipeline $cli): void {
            // The CoreContainer. FirebaseAppContract is NOT in it: register()
            // binds into the request-scoped ModuleContainer, which is where
            // anything holding a credential belongs. That is why the command
            // builds its own app through the published factory instead of
            // receiving one — and why a resolution failure is its output
            // rather than its undoing.
            $core = $cli->container();

            $cli->command(new Infrastructure\Cli\FirebaseStatusCommand(
                http:  $core->has(HttpClientPort::class) ? $core->make(HttpClientPort::class) : null,
                cache: $core->has(CachePort::class) ? $core->make(CachePort::class) : null,
                clock: $core->has(ClockPort::class) ? $core->make(ClockPort::class) : null,
            ));
        });
    }
}
