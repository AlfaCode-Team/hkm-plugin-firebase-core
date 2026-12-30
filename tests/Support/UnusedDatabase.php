<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests\Support;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\DatabasePort;

/**
 * A DatabasePort that throws if anything touches it.
 *
 * The kernel's `RegisterPortsStage` requires `DatabasePort` and `CachePort` to
 * be bound before any module loads, so the boot test must supply one even
 * though this plugin has no database at all.
 *
 * Every method throws rather than returning an empty result, deliberately. A
 * stub that answers `[]` would let a future change start reading or writing a
 * table and have the boot test stay green — and "firebase-core quietly grew a
 * database dependency" is precisely the kind of drift this plugin exists to
 * prevent, since it would then need `database.management` in `requires[]` and
 * would stop being usable in a project that has no database.
 */
final class UnusedDatabase implements DatabasePort
{
    public function query(string $sql, array $params = []): array
    {
        throw $this->refuse(__FUNCTION__);
    }

    public function queryOne(string $sql, array $params = []): ?array
    {
        throw $this->refuse(__FUNCTION__);
    }

    public function execute(string $sql, array $params = []): int
    {
        throw $this->refuse(__FUNCTION__);
    }

    public function upsert(
        string $table,
        array $values,
        array $conflictColumns,
        ?array $updateColumns = null,
    ): int {
        throw $this->refuse(__FUNCTION__);
    }

    public function lastInsertId(?string $sequence = null): string
    {
        throw $this->refuse(__FUNCTION__);
    }

    public function beginTransaction(): void
    {
        throw $this->refuse(__FUNCTION__);
    }

    public function commit(): void
    {
        throw $this->refuse(__FUNCTION__);
    }

    public function rollback(): void
    {
        throw $this->refuse(__FUNCTION__);
    }

    public function inTransaction(): bool
    {
        return false;
    }

    private function refuse(string $method): \LogicException
    {
        return new \LogicException(\sprintf(
            'firebase-core has no database and must not acquire one: %s() was called. If this is '
            . 'intentional, the plugin now needs "database.management" in its requires[], and it '
            . 'stops being installable in a project that has no database.',
            $method,
        ));
    }
}
