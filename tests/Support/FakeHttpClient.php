<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests\Support;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\PendingRequestContract;

/**
 * An HttpClientPort that records what was sent and replays scripted answers.
 *
 * This suite asserts the EXACT request built against each endpoint's published
 * contract, because that is the half that is entirely this plugin's and it is
 * where the expensive mistakes live: `scope` space-delimited for the OAuth2
 * endpoint but `scopes` comma-delimited for the metadata server, an
 * impersonation response read as `access_token` when it is `accessToken`, a
 * `Metadata-Flavor` header omitted. Every one of those produces a request
 * Google answers in a way that looks like a permissions problem.
 *
 * What it cannot catch is a mistaken reading of a contract. That limit is
 * stated in the README rather than papered over.
 */
final class FakeHttpClient implements HttpClientPort
{
    /** @var list<array{method: string, url: string, options: array<string, mixed>}> */
    public array $sent = [];

    /** @var list<HttpClientResponse> */
    private array $queued = [];

    /** @var ?\Closure(string, string, array<string, mixed>): ?HttpClientResponse */
    private ?\Closure $responder = null;

    /** @param array<mixed>|string|null $json */
    public function queue(int $status, array|string|null $json = null, array $headers = []): self
    {
        $body = \is_string($json)
            ? $json
            : ($json === null ? '' : (string) json_encode($json));

        $this->queued[] = new HttpClientResponse($status, $body, $headers);

        return $this;
    }

    /**
     * Answer by URL rather than in order.
     *
     * Needed because several paths here make more than one request and the
     * order depends on what is cached — a token exchange may or may not precede
     * the call it authenticates. A queue would make those tests assert ordering
     * they do not care about.
     *
     * @param \Closure(string, string, array<string, mixed>): ?HttpClientResponse $responder
     */
    public function respondWith(\Closure $responder): self
    {
        $this->responder = $responder;

        return $this;
    }

    public function request(string $method, string $url, array $options = []): HttpClientResponse
    {
        $this->sent[] = ['method' => $method, 'url' => $url, 'options' => $options];

        if ($this->responder !== null) {
            $answer = ($this->responder)($method, $url, $options);

            if ($answer !== null) {
                return $answer;
            }
        }

        return array_shift($this->queued) ?? new HttpClientResponse(200, '{}');
    }

    public function get(string $url, array $query = []): HttpClientResponse
    {
        return $this->request('GET', $url, ['query' => $query]);
    }

    public function post(string $url, array $data = []): HttpClientResponse
    {
        return $this->request('POST', $url, ['json' => $data]);
    }

    public function put(string $url, array $data = []): HttpClientResponse
    {
        return $this->request('PUT', $url, ['json' => $data]);
    }

    public function patch(string $url, array $data = []): HttpClientResponse
    {
        return $this->request('PATCH', $url, ['json' => $data]);
    }

    public function delete(string $url, array $data = []): HttpClientResponse
    {
        return $this->request('DELETE', $url, ['json' => $data]);
    }

    public function pending(): PendingRequestContract
    {
        throw new \LogicException('This plugin uses request() directly, not pending().');
    }

    /** @return array{method: string, url: string, options: array<string, mixed>}|null */
    public function last(): ?array
    {
        return $this->sent === [] ? null : $this->sent[\count($this->sent) - 1];
    }

    /** The first recorded request whose URL contains $needle. */
    public function firstMatching(string $needle): ?array
    {
        foreach ($this->sent as $request) {
            if (str_contains($request['url'], $needle)) {
                return $request;
            }
        }

        return null;
    }

    /** The decoded `json` option of request $index. @return array<mixed> */
    public function body(int $index = -1): array
    {
        $request = $index < 0 ? $this->last() : ($this->sent[$index] ?? null);

        /** @var mixed $json */
        $json = $request['options']['json'] ?? [];

        return \is_array($json) ? $json : [];
    }

    /** The `form` option of request $index. @return array<string, mixed> */
    public function form(int $index = -1): array
    {
        $request = $index < 0 ? $this->last() : ($this->sent[$index] ?? null);

        /** @var mixed $form */
        $form = $request['options']['form'] ?? [];

        return \is_array($form) ? $form : [];
    }

    /** A header of request $index, matched case-insensitively. */
    public function header(string $name, int $index = -1): ?string
    {
        $request = $index < 0 ? $this->last() : ($this->sent[$index] ?? null);

        /** @var mixed $headers */
        $headers = $request['options']['headers'] ?? [];

        if (!\is_array($headers)) {
            return null;
        }

        foreach ($headers as $key => $value) {
            if (strcasecmp((string) $key, $name) === 0) {
                return (string) $value;
            }
        }

        return null;
    }

    public function count(): int
    {
        return \count($this->sent);
    }

    public function reset(): void
    {
        $this->sent = [];
        $this->queued = [];
    }
}
