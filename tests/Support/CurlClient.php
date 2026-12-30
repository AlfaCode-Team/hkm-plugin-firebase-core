<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests\Support;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\PendingRequestContract;

/**
 * A minimal real HTTP client, for the tests that talk to Google.
 *
 * Deliberately NOT the one from hkm-plugin-http-client: a plugin's test suite
 * depending on a sibling plugin would make this suite unrunnable on its own and
 * couple two independent release cycles. It implements only what the credential
 * types call — a POST with `form`, a timeout, and headers.
 *
 * Used by the `network` group only. Those tests are excluded from the default
 * run: a suite that fails when the machine is offline, or when a corporate proxy
 * intercepts TLS, stops being a signal about the code.
 */
final class CurlClient implements HttpClientPort
{
    public function request(string $method, string $url, array $options = []): HttpClientResponse
    {
        $handle = curl_init();

        $curlOptions = [
            \CURLOPT_URL            => $url,
            \CURLOPT_CUSTOMREQUEST  => $method,
            \CURLOPT_RETURNTRANSFER => true,
            \CURLOPT_TIMEOUT        => (int) ($options['timeout'] ?? 15),
            \CURLOPT_CONNECTTIMEOUT => 10,
        ];

        if (isset($options['form']) && \is_array($options['form'])) {
            $curlOptions[\CURLOPT_POSTFIELDS] = http_build_query($options['form']);
        }

        if (isset($options['json'])) {
            $curlOptions[\CURLOPT_POSTFIELDS] = (string) json_encode($options['json']);
            $options['headers']['Content-Type'] = 'application/json';
        }

        if (isset($options['headers']) && \is_array($options['headers'])) {
            $headers = [];

            foreach ($options['headers'] as $name => $value) {
                $headers[] = $name . ': ' . $value;
            }

            $curlOptions[\CURLOPT_HTTPHEADER] = $headers;
        }

        curl_setopt_array($handle, $curlOptions);

        $body   = curl_exec($handle);
        $status = (int) curl_getinfo($handle, \CURLINFO_RESPONSE_CODE);
        $error  = curl_error($handle);

        // No curl_close(): deprecated in PHP 8.5 and a no-op since 8.0 — the
        // handle is released when it goes out of scope.

        if ($body === false) {
            throw new \RuntimeException('curl failed: ' . $error);
        }

        return new HttpClientResponse($status, (string) $body);
    }

    public function get(string $url, array $query = []): HttpClientResponse
    {
        return $this->request('GET', $url . ($query === [] ? '' : '?' . http_build_query($query)));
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
        throw new \LogicException('Not needed by these tests.');
    }
}
