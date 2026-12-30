<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Domain\ValueObjects;

/**
 * An OAuth2 access token and when it stops working.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE EXPIRY MARGIN IS THE WHOLE POINT OF THIS CLASS
 * ────────────────────────────────────────────────────────────────────────────
 * Google issues these with `expires_in: 3599`. A cache that stores it for 3599
 * seconds and a caller that checks `now < expiry` will both be right and the
 * request will still fail, because the token has to survive the round trip it
 * is attached to — and under a worker that picked up a job, several minutes may
 * pass between resolving the token and sending with it.
 *
 * So {@see self::isUsable()} answers against `expiry - margin`, and the margin
 * defaults to five minutes. The cost of being wrong in this direction is one
 * extra token exchange per hour. The cost of being wrong in the other is a
 * 401 on a request that had no reason to fail, intermittently, under load.
 *
 * The token itself is never logged, never in a message, and `__toString` is not
 * implemented so it cannot land in one accidentally.
 */
final readonly class GrantedToken
{
    /** Seconds before true expiry at which a token is considered spent. */
    public const DEFAULT_MARGIN = 300;

    /**
     * @param string       $value     the bearer token
     * @param int          $expiresAt unix seconds at which Google stops accepting it
     * @param list<string> $scopes    the scope set it was minted for
     */
    public function __construct(
        public string $value,
        public int $expiresAt,
        public array $scopes = [],
    ) {}

    /**
     * Build from a token endpoint's `expires_in`, which is relative.
     *
     * A response with no `expires_in`, or a non-positive one, is treated as
     * already spent rather than as eternal: an unparsable lifetime must not
     * produce a token that is cached forever.
     */
    public static function expiringIn(string $value, int $expiresIn, int $now, array $scopes = []): self
    {
        return new self($value, $expiresIn > 0 ? $now + $expiresIn : $now, $scopes);
    }

    /** Whether it is still worth sending, allowing for the margin. */
    public function isUsable(int $now, int $margin = self::DEFAULT_MARGIN): bool
    {
        return $this->value !== '' && $now < ($this->expiresAt - $margin);
    }

    /**
     * How long this may be cached, in seconds, never negative.
     *
     * The margin is subtracted here too, so a cached entry is evicted before it
     * becomes unusable rather than being fetched and then rejected.
     */
    public function cacheableFor(int $now, int $margin = self::DEFAULT_MARGIN): int
    {
        return max(0, $this->expiresAt - $margin - $now);
    }

    /** The `Authorization` header value. */
    public function header(): string
    {
        return 'Bearer ' . $this->value;
    }
}
