<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Domain\Exceptions;

/**
 * A token could not be minted, exchanged, or verified.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * MINTING AND VERIFYING FAIL FOR OPPOSITE REASONS
 * ────────────────────────────────────────────────────────────────────────────
 * A mint failure is nearly always the server's own configuration: a clock that
 * is wrong, a key that is not a PEM, a service account that was deleted. A
 * *verify* failure is nearly always the caller's token: expired, for another
 * project, or forged. Those want different handling — the first is a 500 and
 * pages somebody, the second is a 401 and does not — so {@see self::isCallerFault}
 * carries the distinction rather than leaving the consumer to pattern-match on
 * the message.
 */
final class TokenException extends FirebaseException
{
    /**
     * @param bool                 $isCallerFault true when the presented token is at fault
     *                                            (verification), false when ours is (minting)
     * @param array<string, mixed> $context
     */
    public function __construct(
        string $message,
        string $operation = 'token',
        public readonly bool $isCallerFault = false,
        array $context = [],
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, $operation, $context, $previous);
    }

    /** A token presented to us is bad: expired, wrong audience, bad signature. */
    public static function rejected(string $message, string $operation, array $context = []): self
    {
        return new self($message, $operation, true, $context);
    }

    /** We could not produce a token: our key, our clock, our configuration. */
    public static function notMinted(
        string $message,
        string $operation,
        array $context = [],
        ?\Throwable $previous = null,
    ): self {
        return new self($message, $operation, false, $context, $previous);
    }
}
