<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\ValueObjects\Scope;
use Plugins\FirebaseCore\Infrastructure\Credentials\ServiceAccountKey;
use Plugins\FirebaseCore\Infrastructure\Token\ScopedAccessToken;
use Plugins\FirebaseCore\Infrastructure\Transport\GoogleTransport;
use Plugins\FirebaseCore\Tests\Support\ArrayCache;
use Plugins\FirebaseCore\Tests\Support\FakeHttpClient;
use Plugins\FirebaseCore\Tests\Support\FixedClock;
use Plugins\FirebaseCore\Tests\Support\TestKeys;

/**
 * Transport behaviour: the 401 refresh, backoff, and error translation.
 */
final class TransportTest extends TestCase
{
    private FakeHttpClient $http;
    private GoogleTransport $transport;
    private ScopedAccessToken $tokens;

    /** @var list<int> milliseconds slept, so a test asserts backoff without waiting */
    private array $slept = [];

    protected function setUp(): void
    {
        $this->http  = new FakeHttpClient();
        $this->slept = [];

        $this->transport = new GoogleTransport(
            $this->http,
            sleeper: function (int $ms): void { $this->slept[] = $ms; },
        );

        $clock = new FixedClock();

        $this->tokens = new ScopedAccessToken(
            ServiceAccountKey::parse(TestKeys::serviceAccountJson(), $this->transport),
            new ArrayCache($clock),
            $clock,
        );

        $this->transport->authenticatedBy($this->tokens);
    }

    // ── Wiring ──────────────────────────────────────────────────────────────

    #[Test]
    public function authenticating_twice_is_refused(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageMatches('/called twice/');

        // A transport that silently swapped minters mid-process is how one
        // tenant's token comes to be attached to another tenant's request.
        $this->transport->authenticatedBy($this->tokens);
    }

    #[Test]
    public function an_unwired_transport_names_the_wiring_error(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessageMatches('/wiring error/');

        (new GoogleTransport($this->http))->send('GET', 'https://x.googleapis.com/v1', []);
    }

    // ── The 401 refresh ─────────────────────────────────────────────────────

    #[Test]
    public function a_401_is_retried_once_with_a_fresh_token(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'stale', 'expires_in' => 3599])
            ->queue(401, ['error' => ['code' => 401, 'status' => 'UNAUTHENTICATED']])
            ->queue(200, ['access_token' => 'fresh', 'expires_in' => 3599])
            ->queue(200, ['ok' => true]);

        $response = $this->transport->send(
            'GET',
            'https://firestore.googleapis.com/v1/x',
            Scope::set(Scope::Datastore),
        );

        self::assertTrue($response->ok());

        // The second attempt carried the NEW token, not the refused one.
        $attempts = array_values(array_filter(
            $this->http->sent,
            static fn(array $r): bool => str_contains($r['url'], 'firestore.googleapis.com'),
        ));

        self::assertCount(2, $attempts);
        self::assertSame('Bearer stale', $attempts[0]['options']['headers']['Authorization']);
        self::assertSame('Bearer fresh', $attempts[1]['options']['headers']['Authorization']);
    }

    #[Test]
    public function a_second_401_is_returned_rather_than_looping(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(401)
            ->queue(200, ['access_token' => 'b', 'expires_in' => 3599])
            ->queue(401);

        // A revoked key 401s forever. Retrying past once turns that into a
        // tight loop against oauth2.googleapis.com — useless, and the fastest
        // way to get rate-limited on top.
        $response = $this->transport->send(
            'GET',
            'https://firestore.googleapis.com/v1/x',
            Scope::set(Scope::Datastore),
        );

        self::assertSame(401, $response->status());
    }

    // ── Backoff ─────────────────────────────────────────────────────────────

    #[Test]
    public function retry_after_in_seconds_is_honoured(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(429, null, ['retry-after' => '7'])
            ->queue(200, ['ok' => true]);

        $this->transport->send(
            'GET',
            'https://firestore.googleapis.com/v1/x',
            Scope::set(Scope::Datastore),
            retries: 1,
        );

        // Backing off on a fixed schedule instead retries before the window
        // opens, which extends the ban rather than waiting it out.
        self::assertSame([7000], $this->slept);
    }

    #[Test]
    public function an_absurd_retry_after_is_capped(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(429, null, ['retry-after' => '86400'])
            ->queue(200, ['ok' => true]);

        $this->transport->send(
            'GET',
            'https://firestore.googleapis.com/v1/x',
            Scope::set(Scope::Datastore),
            retries: 1,
        );

        // A proxy answering `Retry-After: 86400` must not park a worker for a day.
        self::assertSame([20_000], $this->slept);
    }

    #[Test]
    public function backoff_without_retry_after_is_jittered(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(500)
            ->queue(500)
            ->queue(200, ['ok' => true]);

        $this->transport->send(
            'GET',
            'https://firestore.googleapis.com/v1/x',
            Scope::set(Scope::Datastore),
            retries: 2,
        );

        self::assertCount(2, $this->slept);

        // Full jitter in [ceiling/2, ceiling]. Without jitter every worker that
        // hit the same 429 retries at the same millisecond and reproduces the
        // spike that caused it.
        self::assertGreaterThanOrEqual(100, $this->slept[0]);
        self::assertLessThanOrEqual(200, $this->slept[0]);
        self::assertGreaterThanOrEqual(200, $this->slept[1]);
        self::assertLessThanOrEqual(400, $this->slept[1]);
    }

    #[Test]
    public function a_write_is_not_retried_unless_the_caller_asks(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(500)
            ->queue(200, ['ok' => true]);

        // A :commit that timed out may have been applied. Retrying it
        // duplicates the write and the caller never learns, so retries default
        // to zero and are opt-in per call.
        $response = $this->transport->send(
            'POST',
            'https://firestore.googleapis.com/v1/x:commit',
            Scope::set(Scope::Datastore),
            ['writes' => []],
        );

        self::assertSame(500, $response->status());
        self::assertSame([], $this->slept);
    }

    #[Test]
    public function the_kernel_clients_own_retry_is_disabled(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(200, ['ok' => true]);

        $this->transport->send('GET', 'https://firestore.googleapis.com/v1/x', Scope::set(Scope::Datastore));

        // Otherwise a project raising HTTP_CLIENT_RETRY silently doubles every
        // backoff here, and Retry-After is honoured by neither layer.
        $request = (array) $this->http->firstMatching('firestore.googleapis.com');
        self::assertSame(0, $request['options']['retry']);
    }

    // ── Headers ─────────────────────────────────────────────────────────────

    #[Test]
    public function a_callers_headers_survive_the_authorization_merge(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(200, ['ok' => true]);

        $this->transport->send(
            'GET',
            'https://firestore.googleapis.com/v1/x',
            Scope::set(Scope::Datastore),
            null,
            ['headers' => ['X-Goog-User-Project' => 'quota-project', 'Accept' => 'application/json']],
        );

        // array_merge on the outer array would replace the caller's whole
        // `headers` entry with ours.
        self::assertSame('quota-project', $this->http->header('X-Goog-User-Project'));
        self::assertSame('application/json', $this->http->header('Accept'));
        self::assertSame('Bearer a', $this->http->header('Authorization'));
    }

    #[Test]
    public function a_caller_supplied_authorization_does_not_produce_two(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(200, ['ok' => true]);

        $this->transport->send(
            'GET',
            'https://firestore.googleapis.com/v1/x',
            Scope::set(Scope::Datastore),
            null,
            // Lower-case: HTTP headers are case-insensitive, so a naive merge
            // sends both this and ours.
            ['headers' => ['authorization' => 'Bearer caller-supplied']],
        );

        $request = (array) $this->http->firstMatching('firestore.googleapis.com');

        $authHeaders = array_filter(
            array_keys($request['options']['headers']),
            static fn(string $k): bool => strcasecmp($k, 'authorization') === 0,
        );

        self::assertCount(1, $authHeaders);
    }

    // ── Error translation ───────────────────────────────────────────────────

    #[Test]
    public function json_throws_on_a_non_2xx_with_the_status_read(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(404, ['error' => ['code' => 404, 'message' => 'No document', 'status' => 'NOT_FOUND']]);

        try {
            $this->transport->json(
                'GET',
                'https://firestore.googleapis.com/v1/x',
                Scope::set(Scope::Datastore),
            );

            self::fail('Expected a 404 to throw.');
        } catch (ApiException $e) {
            self::assertSame('NOT_FOUND', $e->status);
            self::assertSame(404, $e->httpStatus);
            self::assertFalse($e->retryable);
            self::assertStringContainsString('No document', $e->getMessage());
        }
    }

    #[Test]
    public function send_does_not_throw_on_a_non_2xx(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(404, ['error' => ['status' => 'NOT_FOUND']]);

        // A 404 from a document read means "absent" and a 409 from an index
        // create means "already there" — the latter is what makes a migration
        // idempotent. Throwing would make both unreachable.
        self::assertSame(404, $this->transport->send(
            'GET',
            'https://firestore.googleapis.com/v1/x',
            Scope::set(Scope::Datastore),
        )->status());
    }

    #[Test]
    public function an_empty_body_decodes_to_an_empty_array(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(204);

        // A DELETE answers this way; a caller should not have to special-case
        // the success path.
        self::assertSame([], $this->transport->json(
            'DELETE',
            'https://firestore.googleapis.com/v1/x',
            Scope::set(Scope::Datastore),
        ));
    }

    #[Test]
    public function a_non_json_200_blames_an_interceptor(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(200, '<html>Corporate proxy sign-in required</html>');

        $this->expectException(ApiException::class);
        $this->expectExceptionMessageMatches('/captive portal|TLS-intercepting proxy/');

        $this->transport->json('GET', 'https://firestore.googleapis.com/v1/x', Scope::set(Scope::Datastore));
    }

    #[Test]
    public function a_thrown_transport_failure_names_the_token_endpoint(): void
    {
        $this->http->respondWith(static function (): HttpClientResponse {
            throw new \RuntimeException('Could not resolve host');
        });

        $this->expectException(ApiException::class);
        // A firewall that allows the product host but not oauth2.googleapis.com
        // fails with a connect error naming the wrong host.
        $this->expectExceptionMessageMatches('/oauth2\.googleapis\.com/');

        $this->transport->public('GET', 'https://firestore.googleapis.com/v1/x', retries: 0);
    }

    #[Test]
    public function a_url_in_an_exception_context_has_its_query_dropped(): void
    {
        $this->http
            ->queue(200, ['access_token' => 'a', 'expires_in' => 3599])
            ->queue(400, ['error' => ['status' => 'INVALID_ARGUMENT']]);

        try {
            $this->transport->json(
                'GET',
                // The Realtime Database REST API takes ?auth=<token>.
                'https://db.firebaseio.com/x.json?auth=secret-token',
                Scope::set(Scope::Database),
            );

            self::fail('Expected a 400 to throw.');
        } catch (ApiException $e) {
            self::assertStringNotContainsString('secret-token', (string) $e->context['url']);
            self::assertStringContainsString('(query omitted)', (string) $e->context['url']);
        }
    }
}
