<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use AlfacodeTeam\PhpIoCli\AbstractCommand;
use AlfacodeTeam\PhpIoCli\BufferIO;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Infrastructure\Cli\FirebaseStatusCommand;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * `firebase:status` executed for real, through AbstractCommand::execute().
 *
 * The registration half is asserted in {@see BootTest}; this is the other half.
 * A diagnostic command that fatals, or that reports success on a dead
 * credential, is worse than no command at all — it is consulted precisely when
 * somebody already distrusts the configuration.
 */
final class StatusCommandTest extends TestCase
{
    private FakeHttpClient $http;

    private FixedClock $clock;

    /** @var array<string, string|null> */
    private array $saved = [];

    private const KEYS = [
        'FIREBASE_CREDENTIALS',
        'FIREBASE_PROJECT_ID',
        'FIREBASE_PROJECT_NUMBER',
        'FIREBASE_TENANT_ID',
        'GOOGLE_APPLICATION_CREDENTIALS',
        'APP_ENV',
        'FIRESTORE_EMULATOR_HOST',
        'FIREBASE_AUTH_EMULATOR_HOST',
        'FIREBASE_DATABASE_EMULATOR_HOST',
        'FIREBASE_STORAGE_EMULATOR_HOST',
        'PUBSUB_EMULATOR_HOST',
    ];

    protected function setUp(): void
    {
        $this->http  = new FakeHttpClient();
        $this->clock = new FixedClock();

        // Saved and restored rather than merely unset: this suite shares a
        // process with tests that set these, and leaking FIREBASE_CREDENTIALS
        // out of here would make an unrelated ADC test pass for the wrong
        // reason.
        foreach (self::KEYS as $key) {
            $this->saved[$key] = $_ENV[$key] ?? null;
            unset($_ENV[$key]);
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
    public function it_reports_the_whole_adc_chain_when_no_credential_resolves(): void
    {
        // A laptop with no gcloud file and nothing on the metadata address.
        // Without this the fake answers the metadata probe with `200 {}` and the
        // chain "succeeds" into a credential whose project id is the string
        // "{}" — which is a real trap in this suite, not a hypothetical.
        $this->http->respondWith(static function (string $method, string $url): never {
            throw new \RuntimeException('connection refused: ' . $url);
        });

        $io     = new BufferIO();
        $status = $this->command()->execute([], $io);

        self::assertSame(AbstractCommand::FAILURE, $status);

        $output = $io->getOutput();

        // The trace is the payload. Without it the operator learns only that it
        // failed, which they already knew.
        self::assertStringContainsString('FIREBASE_CREDENTIALS', $output);
        self::assertStringContainsString('GOOGLE_APPLICATION_CREDENTIALS', $output);
    }

    #[Test]
    public function it_exchanges_the_credential_and_says_so(): void
    {
        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson();

        $this->http->queue(200, ['access_token' => 'minted', 'expires_in' => 3600]);

        $io     = new BufferIO();
        $status = $this->command()->execute([], $io);

        $output = $io->getOutput();

        self::assertSame(AbstractCommand::SUCCESS, $status, $output);
        self::assertStringContainsString('access token', $output);
    }

    #[Test]
    public function a_dead_credential_fails_rather_than_reporting_green(): void
    {
        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson();

        // What a revoked key actually looks like: the resolve succeeds, because
        // the file still parses, and the EXCHANGE is what fails. A command that
        // only resolved would be green here, which is the whole reason it mints.
        $this->http->queue(400, ['error' => 'invalid_grant']);

        $io     = new BufferIO();
        $status = $this->command()->execute([], $io);

        self::assertSame(AbstractCommand::FAILURE, $status, $io->getOutput());
    }

    #[Test]
    public function offline_resolves_without_exchanging(): void
    {
        $_ENV['FIREBASE_CREDENTIALS'] = TestKeys::serviceAccountJson();

        // Nothing queued: a request would throw, so this passing is itself the
        // proof that no exchange was attempted.
        $io     = new BufferIO();
        $status = $this->command()->execute(['--offline'], $io);

        self::assertSame(AbstractCommand::SUCCESS, $status, $io->getOutput());
        self::assertStringContainsString('offline', $io->getOutput());
    }

    #[Test]
    public function it_warns_that_the_auth_emulator_cannot_sign_anybody_in(): void
    {
        $_ENV['FIREBASE_PROJECT_ID']            = 'demo-project';
        $_ENV['APP_ENV']                        = 'testing';
        $_ENV['FIREBASE_AUTH_EMULATOR_HOST']    = '127.0.0.1:9099';
        $_ENV['FIRESTORE_EMULATOR_HOST']        = '127.0.0.1:8080';

        $io     = new BufferIO();
        $status = $this->command()->execute([], $io);

        $output = $io->getOutput();

        self::assertSame(AbstractCommand::SUCCESS, $status, $output);

        // The gap nothing else reports. FIREBASE_AUTH_EMULATOR_HOST is honoured
        // everywhere except the one place a developer assumes it works.
        self::assertStringContainsString('SIGN-IN cannot be exercised', $output);
        self::assertStringContainsString('Cloud Firestore', $output);
    }

    #[Test]
    public function the_emulator_path_does_not_pretend_to_authenticate(): void
    {
        $_ENV['FIREBASE_PROJECT_ID']     = 'demo-project';
        $_ENV['APP_ENV']                 = 'testing';
        $_ENV['FIRESTORE_EMULATOR_HOST'] = '127.0.0.1:8080';

        $io = new BufferIO();

        self::assertSame(AbstractCommand::SUCCESS, $this->command()->execute([], $io));

        // Reporting a successful exchange against an emulator would be a lie:
        // the emulator takes the literal string "owner" and verifies nothing.
        self::assertStringContainsString('Skipped', $io->getOutput());
    }

    #[Test]
    public function it_refuses_an_emulator_variable_in_production(): void
    {
        $_ENV['APP_ENV']                 = 'production';
        $_ENV['FIRESTORE_EMULATOR_HOST'] = '127.0.0.1:8080';

        $io     = new BufferIO();
        $status = $this->command()->execute([], $io);

        self::assertSame(AbstractCommand::FAILURE, $status);
        self::assertStringContainsString('Refusing to boot', $io->getOutput());
    }

    #[Test]
    public function it_says_so_when_no_http_client_is_bound(): void
    {
        $io      = new BufferIO();
        $command = new FirebaseStatusCommand();

        self::assertSame(AbstractCommand::FAILURE, $command->execute([], $io));
        self::assertStringContainsString('http.client', $io->getOutput());
    }

    private function command(): FirebaseStatusCommand
    {
        return new FirebaseStatusCommand(
            http:  $this->http,
            cache: new ArrayCache($this->clock),
            clock: $this->clock,
        );
    }
}
