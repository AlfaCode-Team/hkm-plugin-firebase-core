<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use AlfacodeTeam\PhpServicePlatform\Kernel\Http\Request;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\DatabasePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Kernel;
use AlfacodeTeam\PhpServicePlatform\Kernel\Security\Contracts\SecurityLayerContract;
use AlfacodeTeam\PhpServicePlatform\Kernel\Security\SecurityVerdict;
use AlfacodeTeam\PhpServicePlatform\Kernel\Support\Paths;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\API\Contracts\AuthTokenContract;
use Plugins\FirebaseCore\API\Contracts\FirebaseAppContract;
use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\API\Contracts\GoogleSignerContract;
use Plugins\FirebaseCore\API\Contracts\GoogleTokenContract;
use Plugins\FirebaseCore\API\Contracts\TokenVerifierContract;
use Plugins\FirebaseCore\Infrastructure\Cli\FirebaseStatusCommand;
use Plugins\FirebaseCore\Provider;
use Plugins\FirebaseCore\Tests\Fixtures\HttpClientStub\Provider as HttpClientStubProvider;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\UnusedDatabase;

/**
 * The plugin through the REAL boot pipeline.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY A CONTAINER TEST IS NOT ENOUGH
 * ────────────────────────────────────────────────────────────────────────────
 * Everything this plugin declares in `module.json` — a `solves` domain, a
 * `requires[]`, five `exposes[]` entries and twelve env keys — is read and
 * validated by the BOOT COMPILER, not by PHP. An env var the code reads but the
 * manifest does not declare, a `requires[]` entry naming a domain no module
 * publishes, a contract name in `exposes[]` that does not resolve: every one of
 * those is a boot failure, and NONE is visible to `php -l`, to a type checker,
 * or to a test that constructs a service by hand.
 *
 * This is the test that reads the manifest the way the kernel does.
 */
final class BootTest extends TestCase
{
    private string $root;
    private ?string $previousBase = null;
    private ?string $previousProject = null;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/firebase-core-boot-' . bin2hex(random_bytes(6));
        mkdir($this->root . '/var/cache/manifests', 0775, true);

        $this->previousBase    = Paths::base();
        $this->previousProject = Paths::project();
    }

    protected function tearDown(): void
    {
        Paths::setBase((string) $this->previousBase);
        Paths::setProject($this->previousProject);

        // Named removal only: deleting by exclusion in a teardown is how a
        // suite comes to remove something it did not create.
        foreach (glob($this->root . '/var/cache/manifests/*') ?: [] as $file) {
            @unlink($file);
        }

        @rmdir($this->root . '/var/cache/manifests');
        @rmdir($this->root . '/var/cache');
        @rmdir($this->root . '/var');
        @rmdir($this->root);
    }

    #[Test]
    public function the_kernel_boots_with_this_module(): void
    {
        $this->kernel();

        // No routes and no commands are declared, so the route manifest exists
        // and holds nothing of ours. Compiling at all is the assertion: a
        // manifest the boot compiler refuses never reaches this point.
        self::assertFileExists($this->root . '/var/cache/manifests/route-manifest.php');
    }

    #[Test]
    public function the_providers_requires_mirrors_the_manifest(): void
    {
        // The kernel reads module.json; ModuleContract::requires() is
        // documentation. When the two disagree the documentation is the half
        // that is wrong, and nothing at runtime notices.
        self::assertSame(
            $this->moduleJson()['requires'],
            (new Provider())->requires(),
        );
    }

    #[Test]
    public function the_providers_solves_mirrors_the_manifest(): void
    {
        self::assertSame($this->moduleJson()['solves'], (new Provider())->solves());
    }

    #[Test]
    public function the_providers_exposes_mirrors_the_manifest(): void
    {
        self::assertSame($this->moduleJson()['exposes'], (new Provider())->exposes());
    }

    #[Test]
    public function every_exposed_contract_exists(): void
    {
        foreach ($this->moduleJson()['exposes'] as $contract) {
            self::assertTrue(
                interface_exists($contract) || class_exists($contract),
                $contract . ' is named in exposes[] and does not exist',
            );
        }
    }

    #[Test]
    public function the_six_published_contracts_are_the_ones_a_consumer_injects(): void
    {
        $expected = [
            FirebaseAppContract::class,
            FirebaseTransportContract::class,
            GoogleTokenContract::class,
            GoogleSignerContract::class,
            TokenVerifierContract::class,
            // 1.2.0. NOT a method on FirebaseAppContract, deliberately: a
            // project may bind its own app and a new method on that interface
            // would break it. Built from the app's published surface instead.
            AuthTokenContract::class,
        ];

        // Pinned so that dropping one from exposes[] — which makes it
        // unresolvable from every consuming plugin, at that plugin's first real
        // request — fails here instead.
        self::assertSame($expected, (new Provider())->exposes());
    }

    #[Test]
    public function every_env_key_the_code_reads_is_declared_in_config(): void
    {
        $declared = array_map(
            static fn(array|string $entry): string => \is_string($entry) ? $entry : (string) $entry['key'],
            $this->moduleJson()['config'],
        );

        // These are read through env() in Provider, CredentialResolver and
        // FirebaseApp. An env var read but not declared FAILS the boot, and the
        // failure appears in whichever project installs the plugin rather than
        // here — which is why this list is asserted rather than trusted.
        $read = [
            'FIREBASE_CREDENTIALS',
            'FIREBASE_PROJECT_ID',
            'FIREBASE_PROJECT_NUMBER',
            'FIREBASE_TENANT_ID',
            'FIREBASE_TIMEOUT',
            'FIREBASE_CONNECT_TIMEOUT',
            // Read by Provider::register() and FirebaseCore::fromEnvironment()
            // to drive the emulator guard, and undeclared until 1.0.1. It is
            // APP_-prefixed, so FrameworkVars treats it as the PROJECT's to own
            // and `hkm plugins enable` will not write it per-plugin — declaring
            // it is documentation, not a claim on it.
            'APP_ENV',
            'GOOGLE_APPLICATION_CREDENTIALS',
            'FIRESTORE_EMULATOR_HOST',
            'FIREBASE_AUTH_EMULATOR_HOST',
            'FIREBASE_DATABASE_EMULATOR_HOST',
            'FIREBASE_STORAGE_EMULATOR_HOST',
            'PUBSUB_EMULATOR_HOST',
        ];

        foreach ($read as $key) {
            self::assertContains($key, $declared, $key . ' is read by the code and not declared in config[]');
        }
    }

    #[Test]
    public function every_emulator_variable_in_the_enum_is_declared(): void
    {
        $declared = array_map(
            static fn(array|string $entry): string => \is_string($entry) ? $entry : (string) $entry['key'],
            $this->moduleJson()['config'],
        );

        // Adding a case to EmulatorTarget without adding it to config[] makes
        // the boot fail the first time anybody sets it — in production, where
        // the guard is the thing that would have caught it.
        foreach (\Plugins\FirebaseCore\Domain\ValueObjects\EmulatorTarget::cases() as $target) {
            self::assertContains($target->value, $declared);
        }
    }

    #[Test]
    public function the_manifest_declares_no_routes_and_one_command(): void
    {
        $manifest = $this->moduleJson();

        // Infrastructure other modules resolve. Anything registered on the HTTP
        // pipeline here would run on requests that never touch Firebase, which
        // is the opposite of the kernel's gated-demand principle.
        self::assertSame([], $manifest['routes']);
        self::assertArrayNotHasKey('groups', $manifest);

        // firebase:status is the one exception, and it is a diagnostic: the ADC
        // chain has six steps and "which one won?" was answerable only by
        // writing PHP until it existed. A command costs an HTTP request nothing
        // — CliPipeline::defer() means it is not even constructed there.
        self::assertCount(1, $manifest['commands']);
        self::assertSame('firebase:status', $manifest['commands'][0]['name']);
        self::assertSame(
            FirebaseStatusCommand::class,
            $manifest['commands'][0]['handler'],
            'The manifest handler must name the class that exists, or `hkm firebase:status` '
            . 'reports "Command not found" with nothing else wrong.',
        );
        self::assertTrue(class_exists(FirebaseStatusCommand::class));
    }

    #[Test]
    public function the_status_command_is_registered_on_the_cli_pipeline(): void
    {
        // The manifest declaration is NOT enough on its own: DeclaredCommands
        // skips any command whose constructor takes a parameter, and this one
        // takes three. Without the $cli->defer() in Provider::boot() the
        // command is declared, documented and absent — which is exactly how
        // hkm-plugin-push lost push:status once.
        // application() is what forces it: it runs materialize(), which executes
        // the deferred closures, and only then registers the manifest-declared
        // leftovers. CliPipeline::commands() on its own returns class-strings
        // and never triggers either, so asserting on it would pass with the
        // registration deleted.
        self::assertTrue(
            $this->kernel()->cli()->application()->has('firebase:status'),
            'firebase:status is declared in module.json but not reachable by name — '
            . 'Provider::boot() must register it on the CLI pipeline.',
        );
    }

    #[Test]
    public function the_declared_kernel_floor_is_a_release_that_exists(): void
    {
        // A floor below the release carrying the symbols this plugin calls
        // installs cleanly and fails at first use.
        self::assertSame('^1.21.0', $this->moduleJson()['kernel']);
    }

    private function kernel(): Kernel
    {
        return Kernel::configure()
            ->withBasePath($this->root)
            ->withProjectPath($this->root)
            // RegisterPortsStage requires both of these before any module
            // loads, even though this plugin uses neither. The database stub
            // throws on every call so that a future change cannot quietly give
            // firebase-core a database dependency with this test still green.
            ->withPorts([
                DatabasePort::class => static fn(): DatabasePort => new UnusedDatabase(),
                CachePort::class    => static fn(): CachePort => new ArrayCache(new FixedClock()),
            ])
            // The kernel refuses to boot with no security layer at all. This
            // one allows everything: what is under test here is the manifest,
            // not the gateway.
            ->withSecurity([self::securityLayer()])
            ->withModules([HttpClientStubProvider::class, Provider::class])
            ->build();
    }

    /** @return array<string, mixed> the plugin's own manifest, read as the kernel reads it */
    private function moduleJson(): array
    {
        return json_decode(
            (string) file_get_contents(\dirname(__DIR__) . '/module.json'),
            true,
            64,
            \JSON_THROW_ON_ERROR,
        );
    }

    private static function securityLayer(): SecurityLayerContract
    {
        return new class implements SecurityLayerContract {
            public function check(Request $request): SecurityVerdict
            {
                return SecurityVerdict::allow($request);
            }
        };
    }
}
