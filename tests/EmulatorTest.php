<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\ValueObjects\EmulatorTarget;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Infrastructure\Credentials\EmulatorCredential;
use Plugins\FirebaseCore\Infrastructure\FirebaseApp;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * Running against the emulator suite, with and without a real credential.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT THIS GUARDS
 * ────────────────────────────────────────────────────────────────────────────
 * The emulators exist so a developer can work with no billed project and no key
 * file. Before this was wired, `boot()` on exactly that machine ended the ADC
 * chain in a `CredentialException` listing five credential types, none of which
 * was the answer — because the answer is that none is needed.
 *
 * Two mechanisms, and they are separable on purpose:
 *
 *   1. `EmulatorCredential` is the LAST step of the chain, so boot succeeds.
 *   2. The transport picks the token from the URL **scheme**, so an emulated
 *      call gets `Bearer owner` and a production call gets a real token — even
 *      in the same process, which is what a mixed setup needs.
 */
#[CoversClass(EmulatorCredential::class)]
final class EmulatorTest extends TestCase
{
    /** @var array<string, string|null> */
    private array $saved = [];

    private const TOUCHED = [
        'FIRESTORE_EMULATOR_HOST',
        'FIREBASE_AUTH_EMULATOR_HOST',
        'FIREBASE_CREDENTIALS',
        'FIREBASE_PROJECT_ID',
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
        foreach ($this->saved as $key => $value) {
            if ($value === null) {
                unset($_ENV[$key]);

                continue;
            }

            $_ENV[$key] = $value;
        }
    }

    #[Test]
    public function a_laptop_with_an_emulator_and_no_credential_boots(): void
    {
        $_ENV['FIRESTORE_EMULATOR_HOST'] = '127.0.0.1:8080';
        $_ENV['FIREBASE_PROJECT_ID']     = 'demo-local';
        $_ENV['APP_ENV']                 = 'local';

        $app = FirebaseApp::boot(
            http:      $this->offlineClient(),
            projectId: 'demo-local',
            appEnv:    'local',
        );

        self::assertSame('demo-local', $app->project()->id);
        self::assertStringContainsString('emulator suite', $app->describe());
        self::assertTrue($app->isEmulated());
    }

    #[Test]
    public function an_emulator_with_no_project_id_is_refused_with_the_reason(): void
    {
        $_ENV['FIRESTORE_EMULATOR_HOST'] = '127.0.0.1:8080';
        $_ENV['APP_ENV']                 = 'local';

        // An emulator still needs a project id to build paths with. Any value
        // does, which is precisely why it cannot be guessed — and a wrong one
        // fails later as a 404 on a path rather than here as a missing setting.
        $this->expectException(CredentialException::class);
        $this->expectExceptionMessageMatches('/FIREBASE_PROJECT_ID/');

        FirebaseApp::boot(http: $this->offlineClient(), appEnv: 'local');
    }

    #[Test]
    public function a_real_credential_beats_the_emulator_credential(): void
    {
        $_ENV['FIRESTORE_EMULATOR_HOST'] = '127.0.0.1:8080';
        $_ENV['APP_ENV']                 = 'local';

        $app = FirebaseApp::boot(
            http:        $this->offlineClient(),
            credentials: TestKeys::serviceAccountJson('real-project'),
            appEnv:      'local',
        );

        // Emulating one product while using another for real is ordinary, and
        // the transport decides per request which token a URL gets. Letting the
        // emulator step win here would downgrade every call in the process to
        // `owner`, and the ones aimed at production would come back 401.
        self::assertStringContainsString('service-account key', $app->describe());
        self::assertStringNotContainsString('emulator suite (no credential', $app->describe());

        // And the emulator is still recorded, because it is still in force for
        // Firestore — winning the credential race does not turn it off.
        self::assertStringContainsString('EMULATED at 127.0.0.1:8080', $app->describe());
    }

    #[Test]
    public function an_emulated_url_gets_owner_and_mints_nothing(): void
    {
        $_ENV['FIRESTORE_EMULATOR_HOST'] = '127.0.0.1:8080';
        $_ENV['FIREBASE_PROJECT_ID']     = 'demo-local';
        $_ENV['APP_ENV']                 = 'local';

        $http = $this->offlineClient();
        $app  = FirebaseApp::boot(http: $http, projectId: 'demo-local', appEnv: 'local');

        $before = \count($http->sent);
        $http->queue(200, '{}');

        $app->transport()->send(
            'GET',
            $app->endpoint('firestore.googleapis.com', EmulatorTarget::Firestore) . '/v1/x',
            Scope::set(Scope::Datastore),
        );

        $sent = \array_slice($http->sent, $before);

        self::assertCount(1, $sent, 'one request: the call itself, and no token exchange before it');
        self::assertStringStartsWith('http://127.0.0.1:8080/', $sent[0]['url']);
        self::assertSame('Bearer owner', $this->authorizationOf($sent[0]));
    }

    #[Test]
    public function a_production_url_still_gets_a_real_token_in_the_same_process(): void
    {
        $_ENV['FIRESTORE_EMULATOR_HOST'] = '127.0.0.1:8080';
        $_ENV['APP_ENV']                 = 'local';

        $http = $this->offlineClient();
        $app  = FirebaseApp::boot(
            http:        $http,
            credentials: TestKeys::serviceAccountJson('real-project'),
            appEnv:      'local',
        );

        $before = \count($http->sent);
        $http->queue(200, '{"access_token":"ya29.real","expires_in":3600}');
        $http->queue(200, '{}');

        // Firestore is emulated; Auth is not. The Auth call must still carry a
        // real token, which is the whole reason the decision is per-URL.
        $app->transport()->send(
            'GET',
            $app->endpoint('identitytoolkit.googleapis.com', EmulatorTarget::Auth) . '/v1/x',
            Scope::set(Scope::IdentityToolkit),
        );

        $sent = \array_slice($http->sent, $before);

        self::assertCount(2, $sent, 'the token exchange, then the call');
        self::assertStringStartsWith('https://identitytoolkit.googleapis.com/', $sent[1]['url']);
        self::assertSame('Bearer ya29.real', $this->authorizationOf($sent[1]));
    }

    #[Test]
    public function the_emulator_credential_mints_the_literal_owner_without_a_network_call(): void
    {
        $credential = new EmulatorCredential('demo-local', ['FIRESTORE_EMULATOR_HOST']);

        $token = $credential->mint(Scope::set(Scope::Datastore), 1_700_000_000);

        self::assertSame(EmulatorTarget::OWNER_TOKEN, $token->value);
        self::assertSame(1_700_000_000 + EmulatorCredential::LIFETIME_SECONDS, $token->expiresAt);
    }

    #[Test]
    public function the_emulator_credential_holds_no_private_key(): void
    {
        $credential = new EmulatorCredential('demo-local');

        // Null, not a blank PEM. A blank key would route to LocalKeySigner and
        // produce a signature that is accepted locally and rejected in
        // production — the worst possible place to find out.
        self::assertNull($credential->privateKey());
        self::assertNull($credential->privateKeyId());
    }

    /**
     * A client that refuses the metadata server, as a machine off Google Cloud does.
     *
     * Without this the ADC chain's metadata probe is answered by the fake's
     * default 200, the resolver picks a MetadataServer credential, and the
     * emulator step is never reached — so a test meaning to exercise the
     * emulator would silently exercise something else and still pass.
     */
    private function offlineClient(): FakeHttpClient
    {
        $http = new FakeHttpClient();

        $http->respondWith(static function (string $method, string $url): ?object {
            if (str_contains($url, 'metadata.google.internal')) {
                throw new \RuntimeException('Could not resolve host: metadata.google.internal');
            }

            return null;
        });

        return $http;
    }

    /** @param array{method: string, url: string, options: array<string, mixed>} $record */
    private function authorizationOf(array $record): ?string
    {
        /** @var array<string, string> $headers */
        $headers = $record['options']['headers'] ?? [];

        foreach ($headers as $name => $value) {
            if (strtolower((string) $name) === 'authorization') {
                return $value;
            }
        }

        return null;
    }
}
