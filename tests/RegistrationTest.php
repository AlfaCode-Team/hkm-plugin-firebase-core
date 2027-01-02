<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use AlfacodeTeam\PhpServicePlatform\Kernel\Container\CoreContainer;
use AlfacodeTeam\PhpServicePlatform\Kernel\Container\ModuleContainer;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\API\Contracts\AuthTokenContract;
use Plugins\FirebaseCore\API\Contracts\FirebaseAppContract;
use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\API\Contracts\GoogleSignerContract;
use Plugins\FirebaseCore\API\Contracts\GoogleTokenContract;
use Plugins\FirebaseCore\API\Contracts\TokenVerifierContract;
use Plugins\FirebaseCore\Provider;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * `Provider::register()` actually run, and every binding resolved.
 *
 * Until 1.2.0 nothing in this suite called `register()` at all: the manifest
 * was asserted, `exposes()` was pinned, the kernel boot was exercised — and the
 * six closures that do the wiring had never executed. A binding that resolves
 * the wrong port, or that forgets a conditional one, fails at a consuming
 * plugin's first real request and nowhere earlier.
 */
final class RegistrationTest extends TestCase
{
    /** @var array<string, string|null> */
    private array $saved = [];

    private const ENV = [
        'FIREBASE_CREDENTIALS', 'FIREBASE_PROJECT_ID', 'FIREBASE_PROJECT_NUMBER',
        'FIREBASE_TENANT_ID', 'GOOGLE_APPLICATION_CREDENTIALS', 'APP_ENV',
        'FIRESTORE_EMULATOR_HOST', 'FIREBASE_AUTH_EMULATOR_HOST',
        'FIREBASE_DATABASE_EMULATOR_HOST', 'FIREBASE_STORAGE_EMULATOR_HOST',
        'PUBSUB_EMULATOR_HOST',
    ];

    protected function setUp(): void
    {
        foreach (self::ENV as $key) {
            $this->saved[$key] = $_ENV[$key] ?? null;
            unset($_ENV[$key]);
        }

        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson();
    }

    protected function tearDown(): void
    {
        foreach ($this->saved as $key => $value) {
            if ($value === null) {
                unset($_ENV[$key]);
                continue;
            }

            $_ENV[$key] = $value;
        }
    }

    #[Test]
    public function every_exposed_contract_resolves_from_a_module_container(): void
    {
        $container = $this->registered();

        $expected = [
            FirebaseAppContract::class,
            FirebaseTransportContract::class,
            GoogleTokenContract::class,
            GoogleSignerContract::class,
            TokenVerifierContract::class,
            AuthTokenContract::class,
        ];

        foreach ($expected as $contract) {
            self::assertInstanceOf($contract, $container->make($contract), $contract . ' does not resolve');
        }
    }

    #[Test]
    public function the_app_is_built_once_per_request_not_once_per_resolution(): void
    {
        $container = $this->registered();

        self::assertSame(
            $container->make(FirebaseAppContract::class),
            $container->make(FirebaseAppContract::class),
            'Resolving the app twice must not resolve the credential twice.',
        );
    }

    #[Test]
    public function the_four_conveniences_come_from_the_one_app(): void
    {
        $container = $this->registered();

        $app = $container->make(FirebaseAppContract::class);

        // One credential and one token cache per request, however many of these
        // a request injects. This FAILED when first written: register() used
        // bind(), which defaults to shared: false, so every resolution built a
        // new app — two credential resolutions for a request injecting the app
        // and the verifier, and on a keyless runtime two metadata-server round
        // trips per request. The Provider docblock had promised "once per
        // request" since 1.0.0. Fixed in 1.2.0 by binding these as request
        // singletons; this assertion is what holds it.
        self::assertSame($app->transport(), $container->make(FirebaseTransportContract::class));
        self::assertSame($app->tokens(), $container->make(GoogleTokenContract::class));
        self::assertSame($app->signer(), $container->make(GoogleSignerContract::class));
        self::assertSame($app->verifier(), $container->make(TokenVerifierContract::class));
    }

    #[Test]
    public function the_auth_token_minter_is_wired_to_a_working_clock(): void
    {
        $clock     = new FixedClock();
        $container = $this->registered($clock);

        $token  = $container->make(AuthTokenContract::class)->createCustomToken('user-1', [], 600);
        $claims = $this->claims($token);

        // The binding resolves ClockPort conditionally. If it silently passed
        // null, `iat` would be the real time here and this would fail — which is
        // the only way to tell the two apart from outside.
        self::assertSame($clock->timestamp(), $claims['iat']);
        self::assertSame($clock->timestamp() + 600, $claims['exp']);
    }

    #[Test]
    public function the_auth_token_minter_works_with_no_clock_port_bound(): void
    {
        $core = new CoreContainer();
        $core->bind(HttpClientPort::class, static fn (): HttpClientPort => new FakeHttpClient());

        // No ClockPort and no CachePort: the minimum a project can bind and
        // still have firebase.core work. The conditional branches in register()
        // are the thing under test.
        $container = new ModuleContainer($core);
        (new Provider())->register($container);

        $before = time();
        $claims = $this->claims(
            $container->make(AuthTokenContract::class)->createCustomToken('user-1', [], 600),
        );

        self::assertGreaterThanOrEqual($before, $claims['iat']);
        self::assertSame($claims['iat'] + 600, $claims['exp']);
    }

    #[Test]
    public function a_project_binding_its_own_app_is_honoured(): void
    {
        $core = new CoreContainer();
        $core->bind(HttpClientPort::class, static fn (): HttpClientPort => new FakeHttpClient());

        $container = new ModuleContainer($core);

        // A stub rather than a hand-written fake: FirebaseAppContract has
        // eleven methods and this test cares about none of them, only about
        // which object comes back.
        $ours = $this->createStub(FirebaseAppContract::class);

        $container->bind(FirebaseAppContract::class, static fn (): FirebaseAppContract => $ours);
        (new Provider())->register($container);

        // register() must not overwrite it — a project binds its own app for a
        // test fake, or to hand every tenant a pre-resolved one.
        self::assertSame($ours, $container->make(FirebaseAppContract::class));
    }

    private function registered(?ClockPort $clock = null): ModuleContainer
    {
        $core  = new CoreContainer();
        $clock ??= new FixedClock();

        $core->bind(HttpClientPort::class, static fn (): HttpClientPort => new FakeHttpClient());
        $core->bind(ClockPort::class, static fn (): ClockPort => $clock);
        $core->bind(CachePort::class, static fn (): CachePort => new ArrayCache($clock));

        $container = new ModuleContainer($core);

        (new Provider())->register($container);

        return $container;
    }

    /** @return array<string, mixed> */
    private function claims(string $token): array
    {
        $payload = explode('.', $token)[1] ?? '';

        $decoded = json_decode((string) base64_decode(strtr($payload, '-_', '+/'), false), true);

        self::assertIsArray($decoded);

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }
}
