<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Infrastructure\Credentials\ServiceAccountKey;
use Plugins\FirebaseCore\Infrastructure\Jwt\Jwt;
use Plugins\FirebaseCore\Infrastructure\Token\IamSigner;
use Plugins\FirebaseCore\Infrastructure\Token\ScopedAccessToken;
use Plugins\FirebaseCore\Infrastructure\Transport\GoogleTransport;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * Signing through the IAM Credentials API — the path that makes Cloud Run work.
 */
final class IamSignerTest extends TestCase
{
    private FakeHttpClient $http;
    private GoogleTransport $transport;

    protected function setUp(): void
    {
        $this->http      = new FakeHttpClient();
        $this->transport = new GoogleTransport($this->http);

        $clock = new FixedClock();

        $this->transport->authenticatedBy(new ScopedAccessToken(
            ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport),
            new ArrayCache($clock),
            $clock,
        ));
    }

    #[Test]
    public function a_jwt_signed_through_signblob_verifies_against_the_real_key(): void
    {
        $keys = TestKeys::rsa();

        $this->http->respondWith(static function (string $method, string $url, array $options) use ($keys) {
            if (str_contains($url, 'oauth2.googleapis.com')) {
                return new HttpClientResponse(200, (string) json_encode([
                    'access_token' => 'tok',
                    'expires_in'   => 3599,
                ]));
            }

            // Stand in for Google: sign the payload it was handed with the real
            // key, and answer in signBlob's own shape — STANDARD base64, which
            // is the hazard this test exists for.
            $payload = base64_decode((string) $options['json']['payload'], true);

            $signature = '';
            openssl_sign((string) $payload, $signature, $keys['private'], OPENSSL_ALGO_SHA256);

            return new HttpClientResponse(200, (string) json_encode([
                'keyId'      => 'remote-key-1',
                'signedBlob' => base64_encode($signature),
            ]));
        });

        $token = (new IamSigner('svc@test-project.iam.gserviceaccount.com', $this->transport))
            ->mintJwt(['uid' => 'user-1', 'iat' => 1_700_000_000, 'exp' => 1_700_003_600]);

        [$header, $payload, $signature] = explode('.', $token);

        // The signature must cover exactly the bytes that were sent. If the
        // assembly in IamSigner ever diverges from Jwt::rs256's, this is the
        // only test that notices — the token still LOOKS valid.
        self::assertSame(1, openssl_verify(
            $header . '.' . $payload,
            Jwt::decode($signature),
            $keys['public'],
            OPENSSL_ALGO_SHA256,
        ));
    }

    #[Test]
    public function the_request_carries_the_payload_base64_encoded(): void
    {
        $this->queueSignature();

        (new IamSigner('svc@test-project.iam.gserviceaccount.com', $this->transport))->sign('hello');

        $request = (array) $this->http->firstMatching('signBlob');

        self::assertSame(base64_encode('hello'), $request['options']['json']['payload']);
        self::assertStringContainsString(
            '/v1/projects/-/serviceAccounts/svc@test-project.iam.gserviceaccount.com:signBlob',
            $request['url'],
        );
    }

    #[Test]
    public function a_signature_containing_base64_special_characters_round_trips(): void
    {
        // The bug this guards: decoding signBlob's STANDARD base64 as base64url
        // succeeds on most inputs and silently corrupts the ones containing
        // `+` or `/` — producing a signature that fails verification perhaps
        // one time in four, which looks like an intermittent clock problem.
        $raw = random_bytes(256);

        self::assertStringContainsString(
            '+',
            base64_encode($raw) . '+',
            'sanity: the encoding alphabet includes +',
        );

        $this->http->respondWith(static function (string $method, string $url) use ($raw) {
            if (str_contains($url, 'oauth2.googleapis.com')) {
                return new HttpClientResponse(200, (string) json_encode([
                    'access_token' => 'tok', 'expires_in' => 3599,
                ]));
            }

            return new HttpClientResponse(200, (string) json_encode([
                'signedBlob' => base64_encode($raw),
            ]));
        });

        self::assertSame(
            $raw,
            (new IamSigner('svc@test-project.iam.gserviceaccount.com', $this->transport))->sign('x'),
        );
    }

    #[Test]
    public function a_403_names_the_grant_the_self_grant_case_and_the_api(): void
    {
        $this->http->respondWith(static function (string $method, string $url) {
            if (str_contains($url, 'oauth2.googleapis.com')) {
                return new HttpClientResponse(200, (string) json_encode([
                    'access_token' => 'tok', 'expires_in' => 3599,
                ]));
            }

            return new HttpClientResponse(403, (string) json_encode([
                'error' => ['status' => 'PERMISSION_DENIED', 'message' => 'Permission iam.serviceAccounts.signBlob denied'],
            ]));
        });

        try {
            (new IamSigner('svc@test-project.iam.gserviceaccount.com', $this->transport))->sign('x');

            self::fail('Expected a 403 to be reported.');
        } catch (ApiException $e) {
            $hint = (string) $e->context['hint'];

            self::assertStringContainsString('serviceAccountTokenCreator', $hint);
            // Required even when the caller IS that account, which reads as
            // absurd and is nonetheless how it works.
            self::assertStringContainsString('even when the caller IS that same account', $hint);
            // And the API is not enabled by default on a new project.
            self::assertStringContainsString('iamcredentials.googleapis.com', $hint);
        }
    }

    #[Test]
    public function signing_without_a_service_account_identity_says_what_to_do(): void
    {
        $this->expectException(TokenException::class);
        // A gcloud user credential is a person; signBlob acts only as a service
        // account.
        $this->expectExceptionMessageMatches('/is a person, not a service account/');

        (new IamSigner('', $this->transport))->sign('x');
    }

    #[Test]
    public function it_reports_that_it_does_not_sign_locally(): void
    {
        // Worth knowing before signing in a loop: this is a round trip and a
        // quota per signature.
        self::assertFalse((new IamSigner('x@y.iam.gserviceaccount.com', $this->transport))->signsLocally());
    }

    #[Test]
    public function an_email_that_would_change_the_addressed_method_is_refused(): void
    {
        $this->expectException(TokenException::class);
        $this->expectExceptionMessageMatches('/cannot be placed in a request path/');

        (new IamSigner('evil@x.com:generateAccessToken?x=', $this->transport))->sign('x');
    }

    private function queueSignature(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'tok', 'expires_in' => 3599])
            ->queue(200, ['keyId' => 'k', 'signedBlob' => base64_encode('signature-bytes')]);
    }
}
