<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests;

use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\Exceptions\FirebaseException;

/**
 * Google's three error envelopes.
 *
 * A parser that knows only the google.rpc.Status shape reports "unknown error"
 * for two thirds of real failures — including every authentication failure,
 * which uses the OAuth2 shape, and every Firebase Auth failure, which uses the
 * Identity Toolkit shape.
 */
final class ApiExceptionTest extends TestCase
{
    #[Test]
    public function the_rpc_status_envelope_is_read(): void
    {
        // Firestore, FCM v1, App Check.
        $e = ApiException::fromBody(400, (string) json_encode([
            'error' => ['code' => 400, 'message' => 'Document already exists', 'status' => 'ALREADY_EXISTS'],
        ]), 'document.create');

        self::assertSame('ALREADY_EXISTS', $e->status);
        self::assertStringContainsString('Document already exists', $e->getMessage());
        self::assertFalse($e->retryable);
    }

    #[Test]
    public function the_identity_toolkit_envelope_falls_back_to_the_message(): void
    {
        // Firebase Authentication. There is no `status` member here: the
        // MESSAGE is the machine code, which is why status falls back to it
        // rather than to a generic string.
        $e = ApiException::fromBody(400, (string) json_encode([
            'error' => [
                'code'    => 400,
                'message' => 'EMAIL_NOT_FOUND',
                'errors'  => [['message' => 'EMAIL_NOT_FOUND', 'domain' => 'global']],
            ],
        ]), 'auth.signin');

        self::assertSame('EMAIL_NOT_FOUND', $e->status);
    }

    #[Test]
    public function the_oauth2_envelope_is_read(): void
    {
        // The token endpoints: a plain STRING where the others have an object.
        $e = ApiException::fromBody(400, (string) json_encode([
            'error'             => 'invalid_grant',
            'error_description' => 'Invalid grant: account not found',
        ]), 'token.exchange');

        self::assertSame('invalid_grant', $e->status);
        self::assertStringContainsString('Invalid grant: account not found', $e->getMessage());
    }

    #[Test]
    public function a_non_json_body_is_kept_verbatim(): void
    {
        $e = ApiException::fromBody(502, '<html><body>502 Bad Gateway</body></html>', 'any');

        // An HTML page from a proxy or a load balancer is itself the diagnosis;
        // summarising it away loses that.
        self::assertStringContainsString('502 Bad Gateway', $e->getMessage());
    }

    #[Test]
    public function a_very_long_body_is_truncated(): void
    {
        $e = ApiException::fromBody(500, str_repeat('x', 5000), 'any');

        self::assertStringContainsString('(truncated)', $e->getMessage());
        self::assertLessThan(700, \strlen($e->getMessage()));
    }

    #[Test]
    public function an_empty_body_says_so(): void
    {
        $e = ApiException::fromBody(503, '', 'any');

        self::assertStringContainsString('(empty body)', $e->getMessage());
    }

    // ── Retryability ────────────────────────────────────────────────────────

    #[Test]
    public function a_429_and_a_5xx_are_retryable(): void
    {
        self::assertTrue(ApiException::fromBody(429, '', 'x')->retryable);
        self::assertTrue(ApiException::fromBody(500, '', 'x')->retryable);
        self::assertTrue(ApiException::fromBody(503, '', 'x')->retryable);
    }

    #[Test]
    public function a_409_is_not_retryable(): void
    {
        // ALREADY_EXISTS will be just as already-existing next time.
        self::assertFalse(ApiException::fromBody(409, (string) json_encode([
            'error' => ['status' => 'ALREADY_EXISTS'],
        ]), 'x')->retryable);
    }

    #[Test]
    public function aborted_is_retryable_even_on_a_4xx(): void
    {
        // Firestore returns ABORTED for a transaction that lost a contention
        // race, which is precisely the case retrying is for.
        self::assertTrue(ApiException::fromBody(400, (string) json_encode([
            'error' => ['status' => 'ABORTED'],
        ]), 'x')->retryable);
    }

    #[Test]
    public function a_transport_failure_is_retryable(): void
    {
        // A connect failure says nothing about whether the request would be
        // accepted, so the same request may well succeed next time.
        $e = ApiException::transport('Could not resolve host', 'x');

        self::assertTrue($e->retryable);
        self::assertSame(0, $e->httpStatus);
        self::assertSame('TRANSPORT', $e->status);
    }

    // ── Redaction ───────────────────────────────────────────────────────────

    #[Test]
    public function a_secret_is_fingerprinted_rather_than_logged(): void
    {
        $fingerprint = FirebaseException::redact('-----BEGIN PRIVATE KEY-----abc');

        // Long enough to tell two credentials apart in a log, short enough to
        // be useless to whoever reads it.
        self::assertMatchesRegularExpression('/^sha256:[0-9a-f]{12}$/', $fingerprint);
        self::assertStringNotContainsString('BEGIN', $fingerprint);
    }

    #[Test]
    public function two_different_secrets_fingerprint_differently(): void
    {
        self::assertNotSame(
            FirebaseException::redact('key-a'),
            FirebaseException::redact('key-b'),
        );
    }
}
