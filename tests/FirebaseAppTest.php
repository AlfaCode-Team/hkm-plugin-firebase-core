<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\ValueObjects\EmulatorTarget;
use Plugins\FirebaseCore\Domain\ValueObjects\Project;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Infrastructure\FirebaseApp;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * Booting the core: the project, the signer choice, and the emulator guard.
 */
final class FirebaseAppTest extends TestCase
{
    private FakeHttpClient $http;

    /** @var array<string, string|false> env values to restore */
    private array $restore = [];

    protected function setUp(): void
    {
        $this->http = new FakeHttpClient();
    }

    protected function tearDown(): void
    {
        foreach ($this->restore as $key => $value) {
            if ($value === false) {
                unset($_ENV[$key]);
            } else {
                $_ENV[$key] = $value;
            }
        }

        $this->restore = [];
    }

    // ── The project ─────────────────────────────────────────────────────────

    #[Test]
    public function the_project_comes_from_the_credential_when_not_overridden(): void
    {
        $app = $this->boot();

        self::assertSame('test-project', $app->project()->id);
    }

    #[Test]
    public function an_explicit_project_id_overrides_the_credentials(): void
    {
        $app = $this->boot(projectId: 'other-project');

        self::assertSame('other-project', $app->project()->id);
    }

    #[Test]
    public function a_credential_with_no_project_id_names_the_variable_to_set(): void
    {
        $this->expectException(CredentialException::class);
        // A gcloud user credential never carries one, which is the single most
        // common local-setup failure because everything looks configured.
        $this->expectExceptionMessageMatches('/FIREBASE_PROJECT_ID must be set/');

        FirebaseApp::boot(
            http: $this->http,
            credentials: (string) json_encode([
                'type'         => 'service_account',
                'private_key'  => TestKeys::rsa()['private'],
                'client_email' => 'svc@x.iam.gserviceaccount.com',
            ]),
            appEnv: 'local',
        );
    }

    // ── Signer selection ────────────────────────────────────────────────────

    #[Test]
    public function a_key_file_signs_locally(): void
    {
        $app = $this->boot();

        self::assertTrue($app->signer()->signsLocally());
        self::assertSame('svc@test-project.iam.gserviceaccount.com', $app->signer()->signingEmail());
    }

    #[Test]
    public function a_locally_minted_jwt_verifies(): void
    {
        $token = $this->boot()->signer()->mintJwt([
            'uid' => 'user-1',
            'iat' => 1_700_000_000,
            'exp' => 1_700_003_600,
        ]);

        [$header, $payload, $signature] = explode('.', $token);

        self::assertSame(1, openssl_verify(
            $header . '.' . $payload,
            \Plugins\FirebaseCore\Infrastructure\Jwt\Jwt::decode($signature),
            TestKeys::rsa()['public'],
            OPENSSL_ALGO_SHA256,
        ));
    }

    // ── Endpoints ───────────────────────────────────────────────────────────

    #[Test]
    public function an_endpoint_is_https_in_production(): void
    {
        self::assertSame(
            'https://firestore.googleapis.com',
            $this->boot()->endpoint('firestore.googleapis.com', EmulatorTarget::Firestore),
        );
    }

    #[Test]
    public function an_emulator_endpoint_is_plain_http(): void
    {
        $this->setEnv('FIRESTORE_EMULATOR_HOST', 'localhost:8080');

        $app = $this->boot();

        // No emulator serves TLS, and https:// against one fails with a TLS
        // error that reads like a certificate problem.
        self::assertSame(
            'http://localhost:8080',
            $app->endpoint('firestore.googleapis.com', EmulatorTarget::Firestore),
        );
        self::assertTrue($app->isEmulated());
    }

    #[Test]
    public function a_scheme_pasted_into_an_emulator_variable_is_stripped(): void
    {
        // Common by hand, and produces `http://http://localhost:8080`, whose
        // connect error names a host of "http".
        $this->setEnv('FIRESTORE_EMULATOR_HOST', 'http://localhost:8080');

        self::assertSame('localhost:8080', $this->boot()->emulatorHost(EmulatorTarget::Firestore));
    }

    #[Test]
    public function one_products_emulator_does_not_redirect_another(): void
    {
        $this->setEnv('FIRESTORE_EMULATOR_HOST', 'localhost:8080');

        $app = $this->boot();

        self::assertNull($app->emulatorHost(EmulatorTarget::Auth));
        self::assertSame(
            'https://identitytoolkit.googleapis.com',
            $app->endpoint('identitytoolkit.googleapis.com', EmulatorTarget::Auth),
        );
    }

    // ── The production emulator guard ───────────────────────────────────────

    #[Test]
    public function an_emulator_variable_in_production_refuses_to_boot(): void
    {
        $this->setEnv('FIRESTORE_EMULATOR_HOST', 'localhost:8080');

        $this->expectException(CredentialException::class);
        // An emulator accepts the bearer token "owner" and verifies nothing,
        // over plain HTTP, at a host the variable names. Left set in production
        // that is a complete authentication bypass — and nothing looks wrong,
        // because the emulator answers normally.
        $this->expectExceptionMessageMatches('/complete authentication bypass/');

        $this->boot(appEnv: 'production');
    }

    #[Test]
    public function an_unset_app_env_is_treated_as_production_by_the_guard(): void
    {
        $this->setEnv('FIREBASE_AUTH_EMULATOR_HOST', 'localhost:9099');

        $this->expectException(CredentialException::class);

        // The safe direction: an unset environment that also has an emulator
        // variable fails to boot rather than quietly trusting the emulator.
        $this->boot(appEnv: 'production');
    }

    #[Test]
    public function emulators_are_allowed_outside_production(): void
    {
        $this->setEnv('FIREBASE_DATABASE_EMULATOR_HOST', 'localhost:9000');

        self::assertTrue($this->boot(appEnv: 'testing')->isEmulated());
    }

    // ── Tenancy ─────────────────────────────────────────────────────────────

    #[Test]
    public function scoping_to_a_tenant_returns_a_new_instance_sharing_the_token_cache(): void
    {
        $app = $this->boot();

        $tenanted = $app->forTenant('tenant-a');

        self::assertNotSame($app, $tenanted);
        self::assertNull($app->project()->tenantId);
        self::assertSame('tenant-a', $tenanted->project()->tenantId);

        // An Identity Platform tenant is a partition WITHIN one project, so the
        // credential and scopes are unchanged and minting per tenant would be
        // one exchange per tenant for identical tokens.
        self::assertSame($app->tokens(), $tenanted->tokens());
    }

    #[Test]
    public function a_tenanted_app_gets_its_own_verifier(): void
    {
        $app = $this->boot();

        // The verifier's expected audience and issuer derive from the project,
        // and a tenant-scoped verifier must refuse tokens from the default pool.
        self::assertNotSame($app->verifier(), $app->forTenant('tenant-a')->verifier());
    }

    // ── describe() ──────────────────────────────────────────────────────────

    #[Test]
    public function describe_names_the_facts_and_no_secret(): void
    {
        $description = $this->boot()->describe();

        self::assertStringContainsString('project test-project', $description);
        self::assertStringContainsString('service-account key', $description);
        self::assertStringContainsString('signs locally', $description);
        // No project number was given, so App Check is unavailable and saying so
        // beats discovering it at the first verification.
        self::assertStringContainsString('App Check unavailable', $description);

        self::assertStringNotContainsString('BEGIN', $description);
        self::assertStringNotContainsString('PRIVATE', $description);
    }

    #[Test]
    public function describe_reports_an_emulator(): void
    {
        $this->setEnv('FIRESTORE_EMULATOR_HOST', 'localhost:8080');

        self::assertStringContainsString(
            'Cloud Firestore EMULATED at localhost:8080',
            $this->boot()->describe(),
        );
    }

    // ── Project value object ────────────────────────────────────────────────

    #[Test]
    public function a_display_name_pasted_as_a_project_id_is_refused(): void
    {
        $this->expectException(CredentialException::class);
        $this->expectExceptionMessageMatches('/display name or the project number/');

        Project::of('My App');
    }

    #[Test]
    public function a_non_numeric_project_number_is_refused(): void
    {
        $this->expectException(CredentialException::class);
        $this->expectExceptionMessageMatches('/is not numeric/');

        Project::of('valid-project', 'not-a-number');
    }

    #[Test]
    public function a_valid_project_builds_its_resource_name(): void
    {
        self::assertSame('projects/my-app-prod', Project::of('my-app-prod')->resource());
    }

    // ── Scope sets ──────────────────────────────────────────────────────────

    #[Test]
    public function a_scope_set_is_sorted_and_deduplicated(): void
    {
        // Sorted so the same set in any order is one cache entry; deduplicated
        // so a caller listing one twice does not mint twice.
        self::assertSame(
            [
                'https://www.googleapis.com/auth/datastore',
                'https://www.googleapis.com/auth/firebase.messaging',
            ],
            Scope::set(Scope::Messaging, Scope::Datastore, Scope::Messaging),
        );
    }

    private function boot(
        string $projectId = '',
        string $projectNumber = '',
        string $appEnv = 'local',
    ): FirebaseApp {
        return FirebaseApp::boot(
            http:          $this->http,
            credentials:   TestKeys::serviceAccountJson(),
            projectId:     $projectId,
            projectNumber: $projectNumber,
            appEnv:        $appEnv,
        );
    }

    private function setEnv(string $key, string $value): void
    {
        $this->restore[$key] = $_ENV[$key] ?? false;
        $_ENV[$key] = $value;
    }
}
