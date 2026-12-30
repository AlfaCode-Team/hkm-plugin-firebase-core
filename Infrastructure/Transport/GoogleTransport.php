<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Transport;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse;
use Plugins\FirebaseCore\API\Contracts\FirebaseTransportContract;
use Plugins\FirebaseCore\API\Contracts\GoogleTokenContract;
use Plugins\FirebaseCore\Domain\Exceptions\ApiException;
use Plugins\FirebaseCore\Domain\ValueObjects\EmulatorTarget;

/**
 * Authenticated, retrying requests to Google, over the kernel's `HttpClientPort`.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE BOOTSTRAP KNOT, STATED PLAINLY
 * ────────────────────────────────────────────────────────────────────────────
 * Minting a token requires an HTTP request. Making an authenticated HTTP
 * request requires a token. Resolving that by having the token minter build its
 * own HTTP client gives two clients with two timeout policies and two retry
 * policies, and the token exchange — the request most worth retrying — gets
 * whichever one nobody configured.
 *
 * So the knot is cut at a named seam instead: {@see self::public()} needs no
 * token, every credential source mints through it, and
 * {@see self::authenticatedBy()} is called ONCE during wiring to hand this
 * object the minter it will use for everything else. Calling it twice throws,
 * because a transport that silently swapped minters mid-process is how one
 * tenant's token comes to be attached to another tenant's request.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * RETRIES ARE THIS CLASS'S, NOT THE HTTP CLIENT'S
 * ────────────────────────────────────────────────────────────────────────────
 * `hkm-plugin-http-client` retries 5xx and 429 itself, but on a fixed schedule
 * and only for idempotent verbs. Both are wrong here:
 *
 *   - Google sends `Retry-After` on a 429. Backing off on a fixed schedule
 *     retries before the window opens, which extends the ban rather than
 *     waiting it out.
 *   - A token exchange is a POST and so is never auto-retried, yet it is the
 *     most retryable request in the system — it has no side effect at all.
 *
 * So `retry => 0` is passed to the client on every call and the backoff lives
 * here, where `Retry-After` can be honoured and where a non-idempotent write
 * can be excluded by the CALLER rather than by the verb.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * A 401 IS RETRIED EXACTLY ONCE
 * ────────────────────────────────────────────────────────────────────────────
 * A 401 on a token believed current means one of: the cached token went stale
 * across a deploy, the key was revoked, the service account was deleted, or
 * this server's clock is wrong. Discarding the cached token and retrying once
 * separates the first from the rest. Retrying more than once turns a revoked
 * key into a tight loop against `oauth2.googleapis.com`, which is both useless
 * and the fastest way to get rate-limited.
 */
final class GoogleTransport implements FirebaseTransportContract
{
    /** Base for exponential backoff, in milliseconds. */
    private const BACKOFF_BASE_MS = 200;

    /** Never sleep longer than this between attempts, whatever Retry-After says. */
    private const MAX_BACKOFF_MS = 20_000;

    private ?GoogleTokenContract $tokens = null;

    /** @var ?\Closure(int): void a sleep, injectable so tests do not wait */
    private ?\Closure $sleeper;

    /**
     * @param ?\Closure(int): void $sleeper milliseconds; null uses usleep
     */
    public function __construct(
        private readonly HttpClientPort $http,
        private readonly int $timeout = 15,
        private readonly int $connectTimeout = 5,
        ?\Closure $sleeper = null,
    ) {
        $this->sleeper = $sleeper;
    }

    /**
     * Hand this transport the token minter. Wiring only, exactly once.
     *
     * @throws \LogicException on a second call
     */
    public function authenticatedBy(GoogleTokenContract $tokens): void
    {
        if ($this->tokens !== null) {
            throw new \LogicException(
                'GoogleTransport::authenticatedBy() was called twice. A transport serves one '
                . 'credential for its lifetime; to use another project, build another transport '
                . '— FirebaseAppContract::forProject() does exactly that.',
            );
        }

        $this->tokens = $tokens;
    }

    public function send(
        string $method,
        string $url,
        array $scopes,
        ?array $json = null,
        array $options = [],
        int $retries = 0,
    ): HttpClientResponse {
        // ── An emulator gets the literal `owner`, never a real token ────────
        //
        // Every emulator in the suite accepts `Authorization: Bearer owner` as
        // full admin and verifies nothing. Deciding this from the URL SCHEME
        // rather than from a flag on the app is what makes a mixed setup work:
        // emulate Firestore while using real Auth, and the Firestore calls —
        // which FirebaseApp::endpoint() builds as http:// — get `owner` while
        // the Auth calls, https://, get a real token. A per-app flag would have
        // to be all or nothing.
        //
        // It is also the safer direction on its own terms: a real OAuth access
        // token is a bearer credential, and putting one on a plaintext
        // connection hands it to anyone on the path. There is no legitimate
        // reason to do that, so plain HTTP is treated as "not production" in
        // both senses and never carries one.
        if ($this->isEmulated($url)) {
            return $this->dispatch(
                $method,
                $url,
                $json,
                $this->merge($options, ['Authorization' => 'Bearer ' . EmulatorTarget::OWNER_TOKEN]),
                $this->operationFor($method, $url),
            );
        }

        $tokens = $this->requireTokens();

        $attempt = 0;
        $refreshed = false;

        while (true) {
            $response = $this->dispatch(
                $method,
                $url,
                $json,
                $this->merge($options, ['Authorization' => $tokens->header($scopes)]),
                $this->operationFor($method, $url),
            );

            // ── A 401: discard the token and try once more, then give up ────
            if ($response->status() === 401 && !$refreshed) {
                $tokens->forget($scopes);
                $refreshed = true;

                continue;
            }

            if ($attempt >= $retries || !$this->isRetryable($response)) {
                return $response;
            }

            $this->sleep($this->backoffMs($attempt, $response->header('retry-after')));
            $attempt++;
        }
    }

    /**
     * Whether this URL addresses an emulator rather than Google.
     *
     * Scheme, not host: an emulator may be reached at `localhost`, at a
     * container name, at a LAN address or through a tunnel, and matching on
     * host would have to guess at all of them. `FirebaseApp::endpoint()`
     * produces `http://` for an emulator and `https://` for production, which
     * makes the scheme the reliable signal.
     */
    private function isEmulated(string $url): bool
    {
        return str_starts_with(strtolower($url), 'http://');
    }

    public function json(
        string $method,
        string $url,
        array $scopes,
        ?array $json = null,
        array $options = [],
        int $retries = 0,
    ): array {
        $operation = $this->operationFor($method, $url);
        $response  = $this->send($method, $url, $scopes, $json, $options, $retries);

        if (!$response->ok()) {
            throw ApiException::fromBody(
                $response->status(),
                $response->body(),
                $operation,
                ['url' => self::sanitiseUrl($url)],
            );
        }

        $body = $response->body();

        // 204, and a 200 with an empty body, both mean "done, nothing to say".
        // Returning [] rather than throwing matters: a DELETE answers this way
        // and a caller should not have to special-case the success path.
        if (trim($body) === '') {
            return [];
        }

        /** @var mixed $decoded */
        $decoded = json_decode($body, true);

        if (!\is_array($decoded)) {
            throw new ApiException(
                \sprintf(
                    'Google answered %s with HTTP %d and a body that is not JSON. If something '
                    . 'other than Google is answering — a captive portal, a TLS-intercepting '
                    . 'proxy — this is what it looks like.',
                    $operation,
                    $response->status(),
                ),
                $operation,
                $response->status(),
                'MALFORMED',
                false,
                ['url' => self::sanitiseUrl($url)],
            );
        }

        return $decoded;
    }

    public function public(
        string $method,
        string $url,
        array $options = [],
        int $retries = 2,
    ): HttpClientResponse {
        $operation = $this->operationFor($method, $url);

        $attempt = 0;

        while (true) {
            $response = $this->dispatch($method, $url, null, $options, $operation);

            if ($attempt >= $retries || !$this->isRetryable($response)) {
                return $response;
            }

            $this->sleep($this->backoffMs($attempt, $response->header('retry-after')));
            $attempt++;
        }
    }

    /**
     * One attempt, translating a thrown transport failure into an ApiException.
     *
     * @param ?array<mixed>        $json
     * @param array<string, mixed> $options
     */
    private function dispatch(
        string $method,
        string $url,
        ?array $json,
        array $options,
        string $operation,
    ): HttpClientResponse {
        $request = $options;

        $request['timeout'] ??= $this->timeout;
        $request['connect_timeout'] ??= $this->connectTimeout;

        // Retries belong to this class; see the class docblock. Setting this
        // explicitly rather than relying on a default means a project raising
        // HTTP_CLIENT_RETRY does not silently double every backoff here.
        $request['retry'] = 0;

        if ($json !== null) {
            $request['json'] = $json;
        }

        try {
            return $this->http->request($method, $url, $request);
        } catch (\Throwable $e) {
            throw ApiException::transport(
                \sprintf(
                    'Could not reach Google for %s: %s. A firewall that allows the product host '
                    . 'but not oauth2.googleapis.com fails exactly here.',
                    $operation,
                    $e->getMessage(),
                ),
                $operation,
                $e,
            );
        }
    }

    /**
     * Merge headers without letting one call clobber another's.
     *
     * `array_merge` on the outer array would replace the caller's whole
     * `headers` entry with ours, dropping a `Content-Type` or an
     * `X-Goog-User-Project` the caller set. Header names are matched
     * case-insensitively on the way in, because HTTP headers are and a caller
     * passing `authorization` must not end up sending two.
     *
     * @param array<string, mixed>  $options
     * @param array<string, string> $headers
     *
     * @return array<string, mixed>
     */
    private function merge(array $options, array $headers): array
    {
        /** @var mixed $existing */
        $existing = $options['headers'] ?? [];
        $existing = \is_array($existing) ? $existing : [];

        $lowered = [];

        foreach ($existing as $name => $value) {
            $lowered[strtolower((string) $name)] = [$name, $value];
        }

        foreach ($headers as $name => $value) {
            $lowered[strtolower($name)] = [$name, $value];
        }

        $merged = [];

        foreach ($lowered as [$name, $value]) {
            $merged[$name] = $value;
        }

        $options['headers'] = $merged;

        return $options;
    }

    private function isRetryable(HttpClientResponse $response): bool
    {
        return $response->status() === 429 || $response->status() >= 500;
    }

    /**
     * How long to wait, honouring `Retry-After` when Google sent one.
     *
     * `Retry-After` may be a delay in seconds or an HTTP date; both forms are
     * handled because Google uses the first and intermediaries sometimes
     * rewrite it to the second. Capped, because a proxy answering with
     * `Retry-After: 86400` must not park a worker for a day.
     */
    private function backoffMs(int $attempt, ?string $retryAfter): int
    {
        if ($retryAfter !== null && trim($retryAfter) !== '') {
            $value = trim($retryAfter);

            if (ctype_digit($value)) {
                return min(self::MAX_BACKOFF_MS, (int) $value * 1000);
            }

            $at = strtotime($value);

            if ($at !== false) {
                return min(self::MAX_BACKOFF_MS, max(0, $at - time()) * 1000);
            }
        }

        // Exponential, with full jitter. Without jitter, every worker that hit
        // the same 429 retries at the same millisecond and reproduces the spike
        // that caused it.
        $ceiling = min(self::MAX_BACKOFF_MS, self::BACKOFF_BASE_MS * (2 ** $attempt));

        return random_int((int) ($ceiling / 2), (int) $ceiling);
    }

    private function sleep(int $milliseconds): void
    {
        if ($milliseconds <= 0) {
            return;
        }

        if ($this->sleeper !== null) {
            ($this->sleeper)($milliseconds);

            return;
        }

        usleep($milliseconds * 1000);
    }

    /**
     * @throws \LogicException
     */
    private function requireTokens(): GoogleTokenContract
    {
        if ($this->tokens === null) {
            throw new \LogicException(
                'GoogleTransport was asked for an authenticated request before '
                . 'authenticatedBy() was called. This is a wiring error in the plugin that built '
                . 'it, not a configuration problem.',
            );
        }

        return $this->tokens;
    }

    /** A short operation label from the URL, for messages and logs. */
    private function operationFor(string $method, string $url): string
    {
        $host = parse_url($url, \PHP_URL_HOST);

        return \sprintf('%s %s', strtoupper($method), \is_string($host) ? $host : 'google');
    }

    /**
     * A URL with its query string dropped.
     *
     * Google puts an access token in a query parameter on some legacy
     * endpoints, and the Realtime Database REST API takes `?auth=`. A URL in an
     * exception context ends up in a log, so the query goes.
     */
    private static function sanitiseUrl(string $url): string
    {
        $cut = strpos($url, '?');

        return $cut === false ? $url : substr($url, 0, $cut) . '?(query omitted)';
    }
}
