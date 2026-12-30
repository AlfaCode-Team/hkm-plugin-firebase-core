<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Infrastructure\Credentials\AuthorizedUser;
use Plugins\FirebaseCore\Infrastructure\Credentials\CredentialResolver;
use Plugins\FirebaseCore\Infrastructure\Credentials\ExternalAccount;
use Plugins\FirebaseCore\Infrastructure\Credentials\ImpersonatedServiceAccount;
use Plugins\FirebaseCore\Infrastructure\Credentials\MetadataServer;
use Plugins\FirebaseCore\Infrastructure\Credentials\ServiceAccountKey;
use Plugins\FirebaseCore\Infrastructure\Jwt\Jwt;
use Plugins\FirebaseCore\Infrastructure\Transport\GoogleTransport;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * The five credential types, and the exact request each one makes.
 *
 * The assertions here are about request SHAPE against each endpoint's published
 * contract, because that is where this layer's expensive mistakes live: `scope`
 * space-delimited for OAuth2 but `scopes` comma-delimited for the metadata
 * server, a list where a string was expected, camelCase where snake_case was.
 * Every one produces a request Google answers in a way that reads like an IAM
 * problem.
 */
final class CredentialTest extends TestCase
{
    private FakeHttpClient $http;
    private GoogleTransport $transport;

    protected function setUp(): void
    {
        $this->http      = new FakeHttpClient();
        $this->transport = new GoogleTransport($this->http);
    }

    // ── Parsing a service-account key ───────────────────────────────────────

    #[Test]
    public function inline_json_is_accepted(): void
    {
        $key = ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport);

        self::assertSame('test-project', $key->projectId());
        self::assertSame('svc@test-project.iam.gserviceaccount.com', $key->signingEmail());
        self::assertSame('key-1', $key->privateKeyId());
    }

    #[Test]
    public function a_path_to_the_key_file_is_accepted(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'fbkey') . '.json';
        file_put_contents($path, TestKeys::serviceAccountJson());

        try {
            // Both forms are accepted because both are how it arrives — a
            // mounted file on a server, an env var in a container — and making
            // the operator convert one into the other is a step at which the
            // private key gets mangled.
            $key = ServiceAccountKey::parse($path, $this->transport);

            self::assertSame('test-project', $key->projectId());
        } finally {
            @unlink($path);
        }
    }

    #[Test]
    public function escaped_newlines_in_the_private_key_are_repaired(): void
    {
        // The first thing that goes wrong in every deployment: a PEM whose
        // newlines arrived as the two characters \ and n.
        $key = ServiceAccountKey::parse(
            TestKeys::serviceAccountJson(mangleNewlines: true),
            $this->transport,
        );

        self::assertStringContainsString("-----BEGIN PRIVATE KEY-----\n", (string) $key->privateKey());
        self::assertStringNotContainsString('\\n', (string) $key->privateKey());

        // And it must actually sign.
        self::assertNotSame('', Jwt::rs256(['a' => 1], (string) $key->privateKey()));
    }

    #[Test]
    public function a_missing_path_names_the_working_directory_problem(): void
    {
        $this->expectException(CredentialException::class);
        $this->expectExceptionMessageMatches('/not the project root/');

        ServiceAccountKey::parse('/no/such/key.json', $this->transport);
    }

    #[Test]
    public function an_oauth_client_id_is_refused_by_type(): void
    {
        $this->expectException(CredentialException::class);
        $this->expectExceptionMessageMatches('/cannot sign a server-to-server assertion/');

        ServiceAccountKey::parse(
            (string) json_encode(['type' => 'authorized_user', 'client_id' => 'x']),
            $this->transport,
        );
    }

    #[Test]
    public function a_truncated_key_file_is_refused(): void
    {
        $this->expectException(CredentialException::class);
        $this->expectExceptionMessageMatches('/missing client_email or private_key/');

        ServiceAccountKey::parse(
            (string) json_encode(['type' => 'service_account', 'project_id' => 'p']),
            $this->transport,
        );
    }

    // ── The assertion exchange ──────────────────────────────────────────────

    #[Test]
    public function the_token_exchange_sends_the_documented_form_and_claims(): void
    {
        $this->http->queue(200, ['access_token' => 'ya29.test', 'expires_in' => 3599]);

        $key = ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport);

        $token = $key->mint(Scope::set(Scope::Datastore), 1_700_000_000);

        self::assertSame('ya29.test', $token->value);
        self::assertSame(1_700_000_000 + 3599, $token->expiresAt);

        $request = (array) $this->http->last();

        self::assertSame('POST', $request['method']);
        self::assertSame('https://oauth2.googleapis.com/token', $request['url']);

        $form = $this->http->form();

        // Form-encoded, not JSON: this endpoint takes application/x-www-form-urlencoded.
        self::assertSame('urn:ietf:params:oauth:grant-type:jwt-bearer', $form['grant_type']);
        self::assertArrayHasKey('assertion', $form);

        $claims = json_decode(Jwt::decode(explode('.', (string) $form['assertion'])[1]), true);

        self::assertSame('svc@test-project.iam.gserviceaccount.com', $claims['iss']);
        self::assertSame('svc@test-project.iam.gserviceaccount.com', $claims['sub']);
        self::assertSame('https://oauth2.googleapis.com/token', $claims['aud']);
        // Space-delimited, singular `scope`.
        self::assertSame('https://www.googleapis.com/auth/datastore', $claims['scope']);
        self::assertSame(1_700_000_000, $claims['iat']);
        // At most one hour after iat; Google refuses more.
        self::assertSame(1_700_000_000 + 3600, $claims['exp']);
    }

    #[Test]
    public function a_scopeless_mint_is_refused(): void
    {
        $this->expectException(\Plugins\FirebaseCore\Domain\Exceptions\TokenException::class);
        // Google issues an unscoped token happily; every later call then fails
        // PERMISSION_DENIED, which reads like an IAM misconfiguration.
        $this->expectExceptionMessageMatches('/no permissions/');

        ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport)
            ->mint([], 1_700_000_000);
    }

    #[Test]
    public function invalid_grant_names_the_clock_before_the_key(): void
    {
        $this->http->queue(400, [
            'error'             => 'invalid_grant',
            'error_description' => 'Invalid grant: account not found',
        ]);

        try {
            ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport)
                ->mint(Scope::set(Scope::Datastore), 1_700_000_000);

            self::fail('Expected invalid_grant to be reported.');
        } catch (\Plugins\FirebaseCore\Domain\Exceptions\ApiException $e) {
            $hint = (string) $e->context['hint'];

            // The two causes look identical in Google's own message and demand
            // completely different responses — NTP versus a key rotation. The
            // clock goes first because it is far cheaper to rule out.
            self::assertStringContainsString('clock is wrong', $hint);
            self::assertStringContainsString('revoked or deleted', $hint);
            self::assertStringContainsString('Check the clock FIRST', $hint);
        }
    }

    #[Test]
    public function an_unrecognised_token_error_still_says_where_to_look(): void
    {
        $this->http->queue(400, ['error' => 'something_new']);

        try {
            ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport)
                ->mint(Scope::set(Scope::Datastore), 1_700_000_000);

            self::fail('Expected the error to be reported.');
        } catch (\Plugins\FirebaseCore\Domain\Exceptions\ApiException $e) {
            // The product APIs answer 401 without saying why, so this exchange
            // is the only request that can tell you the key is wrong.
            self::assertStringContainsString('only request that can tell you', (string) $e->context['hint']);
        }
    }

    #[Test]
    public function a_200_with_no_access_token_blames_a_proxy(): void
    {
        $this->expectException(\Plugins\FirebaseCore\Domain\Exceptions\TokenException::class);
        $this->expectExceptionMessageMatches('/captive portal|TLS proxy|DNS hijack/');

        $this->http->queue(200, ['something' => 'else']);

        ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport)
            ->mint(Scope::set(Scope::Datastore), 1_700_000_000);
    }

    // ── The metadata server ─────────────────────────────────────────────────

    #[Test]
    public function the_metadata_request_carries_the_flavor_header_and_opts_out_of_the_ssrf_guard(): void
    {
        $this->http->queue(200, ['access_token' => 'metadata-token', 'expires_in' => 3599]);

        (new MetadataServer($this->transport))->mint(Scope::set(Scope::Messaging), 1_700_000_000);

        // Required: its absence is how the metadata server refuses a request
        // that came from a browser following a link. Without it: 403.
        self::assertSame('Google', $this->http->header('Metadata-Flavor'));

        // The SSRF guard refuses link-local addresses by design, naming
        // 169.254.169.254 specifically. Opting out explicitly matters because
        // the guard is OFF by default — so this works in a default project and
        // breaks in a hardened one, and the hardened setting is the right one.
        $request = (array) $this->http->last();
        self::assertFalse($request['options']['block_private']);
    }

    #[Test]
    public function the_metadata_server_takes_scopes_comma_delimited(): void
    {
        $this->http->queue(200, ['access_token' => 't', 'expires_in' => 3599]);

        (new MetadataServer($this->transport))->mint(
            Scope::set(Scope::Database, Scope::UserInfoEmail),
            1_700_000_000,
        );

        $request = (array) $this->http->last();

        // `scopes` plural and comma-delimited HERE, where the OAuth2 endpoint
        // takes `scope` singular and space-delimited. Using one convention for
        // both yields a token scoped to a single nonsense string.
        self::assertSame(
            'https://www.googleapis.com/auth/firebase.database,'
            . 'https://www.googleapis.com/auth/userinfo.email',
            $request['options']['query']['scopes'] ?? $request['options']['json']['scopes'] ?? null,
        );
    }

    #[Test]
    public function the_metadata_server_is_reported_absent_rather_than_failing(): void
    {
        // Off Google Cloud there is nothing at this address, and the ADC chain
        // must treat that as "not available" rather than as an error.
        $this->http->queue(404);

        self::assertFalse((new MetadataServer($this->transport))->isAvailable());
    }

    // ── gcloud user credentials ─────────────────────────────────────────────

    #[Test]
    public function a_gcloud_credential_exchanges_a_refresh_token(): void
    {
        $this->http->queue(200, ['access_token' => 'user-token', 'expires_in' => 3599]);

        $user = AuthorizedUser::fromArray([
            'type'          => 'authorized_user',
            'client_id'     => 'cid.apps.googleusercontent.com',
            'client_secret' => 'secret',
            'refresh_token' => '1//refresh',
        ], $this->transport);

        $user->mint(Scope::set(Scope::Datastore), 1_700_000_000);

        $form = $this->http->form();

        self::assertSame('refresh_token', $form['grant_type']);
        self::assertSame('1//refresh', $form['refresh_token']);
    }

    #[Test]
    public function a_gcloud_credential_reports_no_service_account_to_sign_as(): void
    {
        $user = AuthorizedUser::fromArray([
            'type'          => 'authorized_user',
            'client_id'     => 'cid',
            'client_secret' => 's',
            'refresh_token' => 'r',
        ], $this->transport);

        // A person, not a service account. Returning a user's email here would
        // put it into a custom token's `iss`, where Firebase requires a service
        // account and answers with an error about the key instead.
        self::assertSame('', $user->signingEmail());
        self::assertNull($user->privateKey());
    }

    // ── Impersonation ───────────────────────────────────────────────────────

    #[Test]
    public function impersonation_sends_scopes_as_a_list_and_reads_camel_case_back(): void
    {
        $source = ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport);

        $this->http->respondWith(static function (string $method, string $url) {
            if (str_contains($url, 'oauth2.googleapis.com')) {
                return new \AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse(
                    200,
                    (string) json_encode(['access_token' => 'source-token', 'expires_in' => 3599]),
                );
            }

            // Note the shape: camelCase, and an RFC 3339 ABSOLUTE timestamp
            // where every other token endpoint sends a relative lifetime.
            return new \AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse(
                200,
                (string) json_encode([
                    'accessToken' => 'impersonated-token',
                    'expireTime'  => '2023-11-14T23:13:20Z',
                ]),
            );
        });

        $token = (new ImpersonatedServiceAccount(
            $source,
            'prod@project.iam.gserviceaccount.com',
            $this->transport,
        ))->mint(Scope::set(Scope::Datastore), 1_700_000_000);

        self::assertSame('impersonated-token', $token->value);
        self::assertSame(strtotime('2023-11-14T23:13:20Z'), $token->expiresAt);

        $body = $this->http->body();

        // A LIST here, where the OAuth2 endpoint takes a delimited string.
        self::assertSame(['https://www.googleapis.com/auth/datastore'], $body['scope']);
        self::assertSame('3600s', $body['lifetime']);

        $generate = (array) $this->http->firstMatching('generateAccessToken');
        self::assertStringContainsString('prod@project.iam.gserviceaccount.com', $generate['url']);
    }

    #[Test]
    public function an_impersonation_denial_names_the_grant_and_where_to_make_it(): void
    {
        $source = ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport);

        $this->http->respondWith(static function (string $method, string $url) {
            if (str_contains($url, 'oauth2.googleapis.com')) {
                return new \AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse(
                    200,
                    (string) json_encode(['access_token' => 't', 'expires_in' => 3599]),
                );
            }

            return new \AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse(403, '{}');
        });

        try {
            (new ImpersonatedServiceAccount($source, 'prod@p.iam.gserviceaccount.com', $this->transport))
                ->mint(Scope::set(Scope::Datastore), 1_700_000_000);

            self::fail('Expected a 403 to be reported.');
        } catch (\Plugins\FirebaseCore\Domain\Exceptions\ApiException $e) {
            // Google's own message names neither the principal nor where to
            // grant the role. Ours names both.
            self::assertStringContainsString('serviceAccountTokenCreator', (string) $e->context['hint']);
            self::assertStringContainsString('not on the project', (string) $e->context['hint']);
        }
    }

    // ── Workload Identity Federation ────────────────────────────────────────

    #[Test]
    public function a_federated_credential_exchanges_a_file_subject_token(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'subject');
        file_put_contents($path, "  eyJhbGciOi.subject.token  \n");

        try {
            $this->http->respondWith(static function (string $method, string $url) {
                if (str_contains($url, 'sts.googleapis.com')) {
                    return new \AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse(
                        200,
                        (string) json_encode(['access_token' => 'federated', 'expires_in' => 3599]),
                    );
                }

                return new \AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse(
                    200,
                    (string) json_encode([
                        'accessToken' => 'final-token',
                        'expireTime'  => '2023-11-14T23:13:20Z',
                    ]),
                );
            });

            $account = ExternalAccount::fromArray([
                'type'               => 'external_account',
                'audience'           => '//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/prov',
                'subject_token_type' => 'urn:ietf:params:oauth:token-type:jwt',
                'token_url'          => ExternalAccount::DEFAULT_STS_URL,
                'credential_source'  => ['file' => $path],
                'service_account_impersonation_url' =>
                    'https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/wif@p.iam.gserviceaccount.com:generateAccessToken',
            ], $this->transport);

            $token = $account->mint(Scope::set(Scope::Datastore), 1_700_000_000);

            // Hop 2 ran: without it the token acts as the pool principal, which
            // most Firebase APIs refuse — a library implementing only hop 1
            // appears to work until the first real call.
            self::assertSame('final-token', $token->value);
            self::assertSame('wif@p.iam.gserviceaccount.com', $account->signingEmail());

            $sts = (array) $this->http->firstMatching('sts.googleapis.com');
            $form = $sts['options']['form'];

            self::assertSame('urn:ietf:params:oauth:grant-type:token-exchange', $form['grant_type']);
            self::assertSame('eyJhbGciOi.subject.token', $form['subject_token']);
            // cloud-platform for the STS hop when impersonation follows: the
            // final scopes are requested at hop 2, and asking STS for them
            // yields a federated token the pool principal was never granted.
            self::assertSame('https://www.googleapis.com/auth/cloud-platform', $form['scope']);
        } finally {
            @unlink($path);
        }
    }

    #[Test]
    public function an_aws_federated_credential_is_refused_by_name(): void
    {
        $this->expectException(CredentialException::class);
        $this->expectExceptionMessageMatches('/SigV4-signed GetCallerIdentity/');

        ExternalAccount::fromArray([
            'type'              => 'external_account',
            'audience'          => '//iam.googleapis.com/projects/1/x',
            'credential_source' => ['environment_id' => 'aws1'],
        ], $this->transport);
    }

    #[Test]
    public function an_executable_credential_source_is_refused_as_code_execution(): void
    {
        $this->expectException(CredentialException::class);
        $this->expectExceptionMessageMatches('/arbitrary code execution/');

        ExternalAccount::fromArray([
            'type'              => 'external_account',
            'audience'          => '//iam.googleapis.com/projects/1/x',
            'credential_source' => ['executable' => ['command' => '/bin/sh -c id']],
        ], $this->transport);
    }

    // ── The ADC chain ───────────────────────────────────────────────────────

    #[Test]
    public function an_explicit_credential_wins_and_is_not_fallen_past_when_malformed(): void
    {
        $this->expectException(CredentialException::class);

        // No fall-through: an explicit credential that is malformed is a
        // configuration error to report. Falling past it is how a deployment
        // ends up silently running on a developer's laptop credential.
        (new CredentialResolver($this->transport))->resolve('{"type":"nonsense"}');
    }

    #[Test]
    public function the_failure_lists_every_step_that_was_tried(): void
    {
        try {
            // No explicit credential, and the metadata server does not answer.
            $this->http->queue(404)->queue(404)->queue(404)->queue(404);

            (new CredentialResolver($this->transport))->resolve('');

            self::markTestSkipped('This machine has an ADC credential, so the chain succeeded.');
        } catch (CredentialException $e) {
            // The whole point: "Unable to create an API client without
            // credentials" is true and useless. This names each step.
            self::assertStringContainsString('FIREBASE_CREDENTIALS is not set', $e->getMessage());
            self::assertStringContainsString('Each step was tried', $e->getMessage());
        }
    }
}
