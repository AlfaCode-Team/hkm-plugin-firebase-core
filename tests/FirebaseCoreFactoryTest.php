<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\API\Contracts\FirebaseAppContract;
use Plugins\FirebaseCore\API\FirebaseCore;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * The published factory, which exists for surfaces that have no container.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT IS ACTUALLY AT RISK HERE
 * ────────────────────────────────────────────────────────────────────────────
 * `Provider::register()` binds FirebaseAppContract into the request-scoped
 * ModuleContainer. `CliPipeline::container()` hands back the CoreContainer, so
 * a consuming plugin registering a command cannot resolve the contract at all
 * — `has()` is simply false on a correctly configured deployment.
 *
 * A plugin that reads that as "Firebase is not installed" degrades silently on
 * the CLI, which is the one surface an operator reaches for when delivery is
 * already broken. This factory is the supported way out, so it has to agree
 * with Provider::register() about which variables are read; a test that only
 * covered the container path would not notice the two drifting.
 */
#[CoversClass(FirebaseCore::class)]
final class FirebaseCoreFactoryTest extends TestCase
{
    /** @var array<string, string|null> */
    private array $saved = [];

    private const TOUCHED = [
        'FIREBASE_CREDENTIALS',
        'FIREBASE_PROJECT_ID',
        'FIREBASE_PROJECT_NUMBER',
        'FIREBASE_TENANT_ID',
        'FIREBASE_TIMEOUT',
        'FIREBASE_CONNECT_TIMEOUT',
        'GOOGLE_APPLICATION_CREDENTIALS',
        'APP_ENV',
    ];

    protected function setUp(): void
    {
        foreach (self::TOUCHED as $key) {
            $this->saved[$key] = $_ENV[$key] ?? null;
            unset($_ENV[$key], $_SERVER[$key]);
        }
    }

    protected function tearDown(): void
    {
        // Restored by NAME. Clearing everything that is not recognised would
        // make this teardown the thing that broke an unrelated test.
        foreach ($this->saved as $key => $value) {
            if ($value === null) {
                unset($_ENV[$key]);

                continue;
            }

            $_ENV[$key] = $value;
        }
    }

    #[Test]
    public function it_builds_an_app_from_the_environment(): void
    {
        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson('env-project');

        $app = FirebaseCore::fromEnvironment(new FakeHttpClient(), new ArrayCache(new FixedClock()));

        self::assertInstanceOf(FirebaseAppContract::class, $app);
        self::assertSame('env-project', $app->project()->id);
    }

    #[Test]
    public function an_explicit_project_id_wins_over_the_credentials_own(): void
    {
        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson('from-the-key');
        $_ENV['FIREBASE_PROJECT_ID']  = 'from-the-env';

        $app = FirebaseCore::fromEnvironment(new FakeHttpClient());

        self::assertSame('from-the-env', $app->project()->id);
    }

    #[Test]
    public function the_tenant_is_carried_through_when_set(): void
    {
        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson('tenanted');
        $_ENV['FIREBASE_TENANT_ID']   = 'tenant-abc';

        self::assertSame('tenant-abc', FirebaseCore::fromEnvironment(new FakeHttpClient())->project()->tenantId);
    }

    #[Test]
    public function an_empty_tenant_variable_is_an_absent_tenant_not_an_empty_one(): void
    {
        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson('untenanted');
        $_ENV['FIREBASE_TENANT_ID']   = '';

        // A present-but-empty variable is how a seeded .env arrives before
        // anybody fills it in. Passing '' through as a tenant id would scope
        // every verification to a tenant pool that does not exist, and the
        // failure reads as a bad token rather than a bad setting.
        self::assertNull(FirebaseCore::fromEnvironment(new FakeHttpClient())->project()->tenantId);
    }

    #[Test]
    public function no_credential_anywhere_is_refused_rather_than_guessed(): void
    {
        $this->expectException(CredentialException::class);

        // Nothing in the environment, no metadata server reachable from a fake
        // client. The ADC chain has to end in a refusal: an app that booted
        // with no credential would fail later, at the first send, with an
        // error about the request rather than the configuration.
        FirebaseCore::fromEnvironment(new FakeHttpClient());
    }

    #[Test]
    public function for_credential_ignores_the_environment_entirely(): void
    {
        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson('the-projects-own');

        $app = FirebaseCore::forCredential(
            new FakeHttpClient(),
            TestKeys::serviceAccountJson('a-plugins-own'),
        );

        // This is the PUSH_FCM_CREDENTIALS case: a plugin sending as its own
        // service account while the rest of the project uses another. Reading
        // FIREBASE_CREDENTIALS here would silently merge the two.
        self::assertSame('a-plugins-own', $app->project()->id);
    }

    #[Test]
    public function an_emulator_variable_in_production_is_refused(): void
    {
        $_ENV['FIREBASE_CREDENTIALS']    = TestKeys::serviceAccountJson('prod-project');
        $_ENV['FIRESTORE_EMULATOR_HOST'] = 'localhost:8080';
        $_ENV['APP_ENV']                 = 'production';

        // The guard lives in FirebaseApp::boot(); what is asserted here is that
        // the factory passes APP_ENV at all. Defaulting it to 'development'
        // would disable the guard for every CLI invocation, which is where a
        // leftover emulator variable is least likely to be noticed.
        $this->expectExceptionMessageMatches('/emulator/i');

        FirebaseCore::fromEnvironment(new FakeHttpClient());
    }

    #[Test]
    public function an_unset_app_env_is_treated_as_production(): void
    {
        $_ENV['FIREBASE_CREDENTIALS']    = TestKeys::serviceAccountJson('unset-env');
        $_ENV['FIRESTORE_EMULATOR_HOST'] = 'localhost:8080';

        // APP_ENV deliberately absent. Defaulting to production is the safe
        // direction: a machine that never set APP_ENV and does have an
        // emulator variable fails loudly rather than quietly talking to a
        // localhost emulator that is not there.
        $this->expectExceptionMessageMatches('/emulator/i');

        FirebaseCore::fromEnvironment(new FakeHttpClient());
    }

    #[Test]
    public function the_factory_cannot_be_instantiated(): void
    {
        $constructor = (new \ReflectionClass(FirebaseCore::class))->getConstructor();

        self::assertNotNull($constructor);
        self::assertTrue($constructor->isPrivate(), 'it is a namespace for two statics, not an object');
    }
}
