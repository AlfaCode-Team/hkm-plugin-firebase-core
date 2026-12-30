<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Domain\Exceptions;

/**
 * The root of every failure this plugin raises.
 *
 * It deliberately does NOT extend the kernel's `FrameworkException`: this is a
 * Domain/ class and Domain imports nothing outside Domain/. The gateway layer
 * translates these into `GatewayException` at the boundary where a caller can
 * do something about it; see the consuming plugins.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT A MESSAGE HERE IS FOR
 * ────────────────────────────────────────────────────────────────────────────
 * Every message names the cause and, where there is one, the fix. The reason is
 * narrow and was learned from the credential path: openssl's own error for a
 * mangled private key is "error:0909006C:PEM routines:get_name:no start line",
 * which tells an operator nothing about the `\n` escapes in their .env that
 * actually caused it. A message that does not name the cause costs an hour.
 *
 * `context` holds the structured facts a log needs. It must NEVER hold key
 * material, an access token, or an assertion — {@see self::redact()} is how a
 * subclass puts a credential-adjacent value in without putting the value in.
 */
class FirebaseException extends \RuntimeException
{
    /**
     * @param string               $operation what was being attempted, e.g. 'token.exchange'
     * @param array<string, mixed> $context   structured facts, never secrets
     */
    public function __construct(
        string $message,
        public readonly string $operation = 'firebase',
        public readonly array $context = [],
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }

    /**
     * A fingerprint of a secret, safe to log.
     *
     * Long enough to tell two credentials apart in a log, short enough to be
     * useless to anyone who reads it. Used when a message must say *which*
     * credential failed without saying what it is.
     */
    public static function redact(string $secret): string
    {
        if ($secret === '') {
            return '(empty)';
        }

        return 'sha256:' . substr(hash('sha256', $secret), 0, 12);
    }
}
