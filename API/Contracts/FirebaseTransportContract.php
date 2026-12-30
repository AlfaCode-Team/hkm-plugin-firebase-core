<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\API\Contracts;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse;

/**
 * An authenticated, retrying request to a Google API.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT THIS SAVES EVERY PRODUCT PLUGIN FROM REWRITING
 * ────────────────────────────────────────────────────────────────────────────
 * Attaching a bearer token is the easy part. The parts each plugin otherwise
 * gets slightly wrong, independently:
 *
 *   - **Retrying a 401 exactly once, with a fresh token.** A 401 on a token
 *     believed current means the key was revoked, the account was deleted, or
 *     the clock is wrong. Discarding the cached token and retrying once
 *     separates "the cache was stale" from those — and retrying more than once
 *     turns a revoked key into a tight loop against Google's token endpoint.
 *   - **Honouring `Retry-After`.** Google sends it on 429. Backing off on a
 *     fixed schedule instead means retrying before the window opens, which
 *     extends the ban.
 *   - **Not retrying a non-idempotent write.** A `:commit` that timed out may
 *     have been applied. Retrying it duplicates the write, and the caller never
 *     learns. Retries are opt-in per call for that reason, and default off for
 *     anything that is not a read.
 *   - **Reading the error envelope.** Google has three of them.
 *     {@see \Plugins\FirebaseCore\Domain\Exceptions\ApiException::fromBody()}.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * IT RETURNS THE KERNEL RESPONSE, NOT A DECODED ARRAY
 * ────────────────────────────────────────────────────────────────────────────
 * {@see self::send()} hands back `HttpClientResponse` because some Google
 * endpoints are not a JSON object: Firestore's `:runQuery` is a streamed JSON
 * *array* of messages, and Realtime Database can stream `text/event-stream`.
 * A transport that decoded for you would make those unreachable.
 *
 * {@see self::json()} is the convenience for the ordinary case, and throws on a
 * non-2xx rather than returning a body the caller has to check.
 */
interface FirebaseTransportContract
{
    /**
     * Send an authenticated request and return the raw response.
     *
     * Does NOT throw on a non-2xx: the caller inspects the status. This matters
     * where a non-2xx is an expected answer rather than a failure — a 404 from
     * a document read means "absent", and a 409 from an index create means
     * "already there", which is what makes a migration idempotent.
     *
     * Throws only when there was no usable response at all: no credential, or a
     * transport failure, or a 401 that survived one retry with a fresh token.
     *
     * @param list<string>         $scopes  the scope set to authenticate with
     * @param ?array<mixed>        $json    a JSON body, or null for none
     * @param array<string, mixed> $options extra kernel HTTP client options;
     *                                      `headers` is merged, not replaced
     * @param int                  $retries attempts after the first, for
     *                                      retryable statuses only. Leave at 0
     *                                      for any non-idempotent write.
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\ApiException        transport failure
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\CredentialException no usable credential
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException      could not mint a token
     */
    public function send(
        string $method,
        string $url,
        array $scopes,
        ?array $json = null,
        array $options = [],
        int $retries = 0,
    ): HttpClientResponse;

    /**
     * The same, decoded, throwing on any non-2xx.
     *
     * @param list<string>         $scopes
     * @param ?array<mixed>        $json
     * @param array<string, mixed> $options
     *
     * @return array<mixed> the decoded body; an empty array for a 204
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\ApiException non-2xx, or a body that is not JSON
     */
    public function json(
        string $method,
        string $url,
        array $scopes,
        ?array $json = null,
        array $options = [],
        int $retries = 0,
    ): array;

    /**
     * An unauthenticated request.
     *
     * For the few Google endpoints that take no credential and must not be sent
     * one: the public key sets used for token verification, and the App Check
     * JWKS. Sending a bearer token to those works and leaks the token's
     * existence into a cache that may be shared by a CDN.
     *
     * @param array<string, mixed> $options
     */
    public function public(string $method, string $url, array $options = [], int $retries = 2): HttpClientResponse;
}
