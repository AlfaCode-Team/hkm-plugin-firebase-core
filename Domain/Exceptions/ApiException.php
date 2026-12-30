<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Domain\Exceptions;

/**
 * A Google API answered with an error.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * GOOGLE HAS THREE ERROR ENVELOPES, NOT ONE
 * ────────────────────────────────────────────────────────────────────────────
 * Which one you get depends on the API, and a parser that knows only the first
 * reports "unknown error" for two thirds of real failures:
 *
 *   1. The google.rpc.Status shape, used by Firestore, FCM v1, App Check:
 *      `{"error": {"code": 400, "message": "...", "status": "INVALID_ARGUMENT"}}`
 *   2. The Identity Toolkit shape, used by Firebase Authentication:
 *      `{"error": {"code": 400, "message": "EMAIL_NOT_FOUND", "errors": [...]}}`
 *      — the message IS the machine code here, which is why `status` falls back
 *      to it rather than to a generic string.
 *   3. The OAuth2 shape, used by the token endpoints:
 *      `{"error": "invalid_grant", "error_description": "..."}`
 *      — a plain string where the others have an object.
 *
 * {@see self::fromBody()} handles all three. A body matching none of them is
 * kept verbatim in the message, truncated, because an HTML error page from a
 * proxy is itself the diagnosis and summarising it away loses that.
 *
 * `status` is the machine-readable code and is what a consumer should branch
 * on. `httpStatus` is the transport's, and the two genuinely disagree: Firestore
 * answers HTTP 200 with a streamed error, and ALREADY_EXISTS arrives as both
 * 409 and 400 depending on the endpoint.
 */
final class ApiException extends FirebaseException
{
    /** The longest raw body kept in a message before truncation. */
    private const BODY_LIMIT = 400;

    /**
     * @param int                  $httpStatus the transport status, 0 when there was no response
     * @param string               $status     the machine code, e.g. 'NOT_FOUND', 'invalid_grant'
     * @param bool                 $retryable  whether retrying the identical request could work
     * @param array<string, mixed> $context
     */
    public function __construct(
        string $message,
        string $operation,
        public readonly int $httpStatus = 0,
        public readonly string $status = '',
        public readonly bool $retryable = false,
        array $context = [],
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $operation, $context, $previous);
    }

    /**
     * Parse whichever envelope arrived.
     *
     * @param array<string, mixed> $context
     */
    public static function fromBody(
        int $httpStatus,
        string $body,
        string $operation,
        array $context = [],
    ): self {
        /** @var mixed $decoded */
        $decoded = json_decode($body, true);

        $status      = '';
        $description = '';

        if (\is_array($decoded) && isset($decoded['error'])) {
            /** @var mixed $error */
            $error = $decoded['error'];

            if (\is_string($error)) {
                // Envelope 3: the OAuth2 token endpoints.
                $status      = $error;
                $description = (string) ($decoded['error_description'] ?? '');
            } elseif (\is_array($error)) {
                // Envelopes 1 and 2. `status` is absent in the Identity Toolkit
                // shape, where the message carries the code instead.
                $description = (string) ($error['message'] ?? '');
                $status      = (string) ($error['status'] ?? $description);
            }
        }

        if ($status === '' && $description === '') {
            // Not JSON, or JSON of an unrecognised shape. Keep it: an HTML page
            // from a proxy or a load balancer is the whole diagnosis.
            $description = trim($body) === ''
                ? '(empty body)'
                : self::truncate($body);
        }

        $message = \sprintf(
            'Google answered HTTP %d for %s%s%s',
            $httpStatus,
            $operation,
            $status !== '' ? ' — ' . $status : '',
            $description !== '' && $description !== $status ? ': ' . $description : '',
        );

        return new self(
            $message,
            $operation,
            $httpStatus,
            $status,
            self::isRetryable($httpStatus, $status),
            $context,
        );
    }

    /** A failure with no HTTP response at all: DNS, TLS, connect timeout. */
    public static function transport(
        string $message,
        string $operation,
        ?\Throwable $previous = null,
    ): self {
        // Retryable: a connect failure says nothing about whether the request
        // would be accepted, so the same request may well succeed next time.
        return new self($message, $operation, 0, 'TRANSPORT', true, [], $previous);
    }

    /**
     * Whether retrying the identical request could plausibly succeed.
     *
     * 429 and 5xx are the uncontroversial cases. UNAVAILABLE and ABORTED are
     * included because Firestore returns ABORTED for a transaction that lost a
     * contention race, which is precisely the case retrying is for. 409 is NOT
     * retryable: ALREADY_EXISTS will be just as already-existing next time.
     */
    private static function isRetryable(int $httpStatus, string $status): bool
    {
        if ($httpStatus === 429 || $httpStatus >= 500) {
            return true;
        }

        return \in_array($status, ['UNAVAILABLE', 'ABORTED', 'RESOURCE_EXHAUSTED', 'INTERNAL'], true);
    }

    private static function truncate(string $body): string
    {
        $clean = preg_replace('/\s+/', ' ', trim($body)) ?? $body;

        return \strlen($clean) <= self::BODY_LIMIT
            ? $clean
            : substr($clean, 0, self::BODY_LIMIT) . '… (truncated)';
    }
}
