<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests\Fixtures\HttpClientStub;

use AlfacodeTeam\PhpServicePlatform\Kernel\Container\ModuleContainer;
use AlfacodeTeam\PhpServicePlatform\Kernel\Contracts\ModuleContract;
use AlfacodeTeam\PhpServicePlatform\Kernel\Events\EventBus;
use AlfacodeTeam\PhpServicePlatform\Kernel\Pipelines\Cli\CliPipeline;
use AlfacodeTeam\PhpServicePlatform\Kernel\Pipelines\Http\HttpPipeline;
use AlfacodeTeam\PhpServicePlatform\Kernel\Pipelines\Worker\WorkerPipeline;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;

/**
 * Stands in for `hkm-plugin-http-client` during the boot test.
 *
 * firebase-core declares `requires: ["http.client"]`, and an unknown domain
 * FAILS the boot with a descriptive message — which is exactly the behaviour
 * under test. Depending on the real plugin as code here would couple two
 * plugin repositories for the sake of one interface, so this publishes the
 * same `solves` domain and binds a fake.
 *
 * It has its own `module.json` because the boot compiler reads one beside every
 * Provider it is given and fails without it — which is itself worth knowing: a
 * Provider is not a module until its manifest exists.
 */
final class Provider implements ModuleContract
{
    public function solves(): string
    {
        return 'http.client';
    }

    public function requires(): array
    {
        return [];
    }

    public function exposes(): array
    {
        return [HttpClientPort::class];
    }

    public function register(ModuleContainer $container): void
    {
        $container->bind(HttpClientPort::class, static fn(): HttpClientPort => new FakeHttpClient());
    }

    public function boot(
        HttpPipeline $http,
        CliPipeline $cli,
        WorkerPipeline $worker,
        EventBus $events,
    ): void {
    }
}
