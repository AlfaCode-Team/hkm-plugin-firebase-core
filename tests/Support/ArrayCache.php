<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests\Support;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\Lock;

/**
 * An in-memory CachePort that honours TTL against an injectable clock.
 *
 * TTL is honoured rather than ignored because the expiry margin is the thing
 * most worth testing about the token cache: a fake that never expires would
 * pass whether or not the margin is applied at all.
 */
final class ArrayCache implements CachePort
{
    /** @var array<string, array{value: mixed, expires: ?int}> */
    public array $entries = [];

    public int $writes = 0;

    public function __construct(public FixedClock $clock) {}

    public function get(string $key): mixed
    {
        $entry = $this->entries[$key] ?? null;

        if ($entry === null) {
            return null;
        }

        if ($entry['expires'] !== null && $entry['expires'] <= $this->clock->timestamp()) {
            unset($this->entries[$key]);

            return null;
        }

        return $entry['value'];
    }

    public function set(string $key, mixed $value, ?int $ttl = null): bool
    {
        $this->writes++;

        $this->entries[$key] = [
            'value'   => $value,
            'expires' => $ttl === null ? null : $this->clock->timestamp() + $ttl,
        ];

        return true;
    }

    public function delete(string $key): bool
    {
        unset($this->entries[$key]);

        return true;
    }

    public function has(string $key): bool
    {
        return $this->get($key) !== null;
    }

    public function remember(string $key, int $ttl, callable $callback): mixed
    {
        $existing = $this->get($key);

        if ($existing !== null) {
            return $existing;
        }

        /** @var mixed $value */
        $value = $callback();

        $this->set($key, $value, $ttl);

        return $value;
    }

    public function increment(string $key, int $by = 1): int
    {
        $value = (int) $this->get($key) + $by;

        $this->set($key, $value);

        return $value;
    }

    public function deletePattern(string $pattern): int
    {
        $removed = 0;
        $regex   = '/^' . str_replace('\*', '.*', preg_quote($pattern, '/')) . '$/';

        foreach (array_keys($this->entries) as $key) {
            if (preg_match($regex, $key) === 1) {
                unset($this->entries[$key]);
                $removed++;
            }
        }

        return $removed;
    }

    public function flush(): bool
    {
        $this->entries = [];

        return true;
    }

    public function lock(string $name, int $seconds = 0, ?string $owner = null): Lock
    {
        throw new \LogicException('This plugin does not use locks.');
    }

    public function restoreLock(string $name, string $owner): Lock
    {
        throw new \LogicException('This plugin does not use locks.');
    }

    /** The one key matching a prefix, for asserting what was cached. */
    public function keysContaining(string $needle): array
    {
        return array_values(array_filter(
            array_keys($this->entries),
            static fn(string $k): bool => str_contains($k, $needle),
        ));
    }
}
