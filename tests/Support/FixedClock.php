<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Tests\Support;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;

/**
 * A clock the test moves by hand.
 *
 * Every expiry rule in this plugin is a comparison against "now", and a test
 * that uses the real clock can only assert the comparison it happens to be on
 * the right side of. Advancing time explicitly is what makes it possible to
 * assert that the expiry MARGIN is applied — that a token with 200 seconds left
 * is treated as spent while one with 400 is not.
 */
final class FixedClock implements ClockPort
{
    public function __construct(private int $timestamp = 1_700_000_000) {}

    public function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('@' . $this->timestamp);
    }

    public function timestamp(): int
    {
        return $this->timestamp;
    }

    public function advance(int $seconds): void
    {
        $this->timestamp += $seconds;
    }
}
