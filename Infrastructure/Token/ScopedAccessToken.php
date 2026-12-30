<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Infrastructure\Token;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use Plugins\FirebaseCore\API\Contracts\GoogleTokenContract;
use Plugins\FirebaseCore\Domain\Exceptions\TokenException;
use Plugins\FirebaseCore\Domain\ValueObjects\GrantedToken;
use Plugins\FirebaseCore\Infrastructure\Credentials\CredentialSource;

/**
 * One access token per scope set, cached and shared.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY THE CACHE KEY LOOKS LIKE THAT
 * ────────────────────────────────────────────────────────────────────────────
 * The key is derived from the credential's identity AND the sorted scope set.
 * Both halves are load-bearing:
 *
 *   - **The credential.** A multi-tenant deployment with one Firebase project
 *     per tenant runs several of these in one process against one shared Redis.
 *     A key derived from scopes alone would serve tenant A's token to tenant
 *     B's request — the exact cross-tenant leak the kernel's container rules
 *     exist to prevent, reintroduced through the cache.
 *   - **The sorted scope set.** Two products asking for the same scope must hit
 *     the same key and share one token; the same scopes listed in a different
 *     order must not mint twice. {@see Scope::set()} sorts for this reason.
 *
 * The credential half is a hash of the type and signing email, never the key
 * material. A key file and a metadata credential for the same account are
 * deliberately indistinguishable here: they mint equivalent tokens, so sharing
 * is correct and halves the exchanges.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * TWO LAYERS, BECAUSE ONE IS NOT ENOUGH
 * ────────────────────────────────────────────────────────────────────────────
 * An in-process memo serves repeated calls within one request without touching
 * Redis — a request that writes ten documents asks for a token ten times. The
 * `CachePort` layer, when bound, serves across requests, which is the
 * difference between one exchange an hour and one per request under PHP-FPM.
 *
 * Without a `CachePort` this still works and {@see self::isShared()} returns
 * false, so a status page can say so. It is worth saying: on a cold connection
 * the exchange is most of the request.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE MEMO MUST NOT OUTLIVE THE REQUEST UNDER SWOOLE
 * ────────────────────────────────────────────────────────────────────────────
 * This object is bound into the request-scoped `ModuleContainer` and discarded
 * with it. It holds no static state, which is the kernel's rule for anything
 * request-scoped: a static here would hold one tenant's token into the next
 * tenant's request in a Swoole worker.
 */
final class ScopedAccessToken implements GoogleTokenContract
{
    /** @var array<string, GrantedToken> in-process memo, keyed by scope-set hash */
    private array $memo = [];

    public function __construct(
        private readonly CredentialSource $source,
        private readonly ?CachePort $cache = null,
        private readonly ?ClockPort $clock = null,
        private readonly int $margin = GrantedToken::DEFAULT_MARGIN,
    ) {}

    public function token(array $scopes): string
    {
        $scopes = $this->normalise($scopes);
        $key    = $this->keyFor($scopes);
        $now    = $this->now();

        // ── 1. This request ─────────────────────────────────────────────────
        if (isset($this->memo[$key]) && $this->memo[$key]->isUsable($now, $this->margin)) {
            return $this->memo[$key]->value;
        }

        // ── 2. The shared cache ─────────────────────────────────────────────
        $cached = $this->fromCache($key, $scopes);

        if ($cached !== null && $cached->isUsable($now, $this->margin)) {
            $this->memo[$key] = $cached;

            return $cached->value;
        }

        // ── 3. Mint ─────────────────────────────────────────────────────────
        $token = $this->source->mint($scopes, $now);

        if (!$token->isUsable($now, $this->margin)) {
            // Google issued a token already inside the expiry margin. The only
            // plausible cause is this server's clock being wrong by more than
            // the margin, and saying so beats caching a token that every
            // request will then discard and re-mint.
            throw TokenException::notMinted(\sprintf(
                'Google issued a token that expires in %d seconds, which is inside the %d-second '
                . 'safety margin. This server\'s clock is almost certainly wrong — check NTP. '
                . 'Caching it would make every request mint a new one.',
                $token->expiresAt - $now,
                $this->margin,
            ), 'token.exchange', ['expires_at' => $token->expiresAt, 'now' => $now]);
        }

        $this->memo[$key] = $token;

        $ttl = $token->cacheableFor($now, $this->margin);

        if ($ttl > 0) {
            $this->cache?->set($key, [
                'value'     => $token->value,
                'expiresAt' => $token->expiresAt,
            ], $ttl);
        }

        return $token->value;
    }

    public function header(array $scopes): string
    {
        return 'Bearer ' . $this->token($scopes);
    }

    public function forget(array $scopes = []): void
    {
        if ($scopes === []) {
            foreach (array_keys($this->memo) as $key) {
                $this->cache?->delete($key);
            }

            $this->memo = [];

            return;
        }

        $key = $this->keyFor($this->normalise($scopes));

        unset($this->memo[$key]);

        $this->cache?->delete($key);
    }

    public function isShared(): bool
    {
        return $this->cache !== null;
    }

    /** Which credential is in play, for `describe()`. */
    public function credential(): CredentialSource
    {
        return $this->source;
    }

    /**
     * @param list<string> $scopes
     *
     * @return list<string>
     */
    private function normalise(array $scopes): array
    {
        $clean = [];

        foreach ($scopes as $scope) {
            $scope = trim($scope);

            if ($scope !== '') {
                $clean[$scope] = true;
            }
        }

        if ($clean === []) {
            throw TokenException::notMinted(
                'No scopes were asked for. Refusing rather than minting an unscoped token, which '
                . 'Google issues without complaint and which then fails PERMISSION_DENIED on '
                . 'every call — a failure that reads like an IAM misconfiguration.',
                'token.scope',
            );
        }

        $scopes = array_keys($clean);

        // Sorted so that the same set in any order is one cache entry.
        sort($scopes);

        return $scopes;
    }

    /** @param list<string> $scopes */
    private function keyFor(array $scopes): string
    {
        return 'firebase:token:' . hash(
            'sha256',
            // The credential identity, so two projects never share an entry.
            // Never the key material itself.
            $this->source->type() . "\0" . $this->source->signingEmail() . "\0" . implode(' ', $scopes),
        );
    }

    /**
     * @param list<string> $scopes
     */
    private function fromCache(string $key, array $scopes): ?GrantedToken
    {
        if ($this->cache === null) {
            return null;
        }

        /** @var mixed $cached */
        $cached = $this->cache->get($key);

        if (!\is_array($cached)
            || !isset($cached['value'], $cached['expiresAt'])
            || !\is_string($cached['value'])) {
            return null;
        }

        return new GrantedToken($cached['value'], (int) $cached['expiresAt'], $scopes);
    }

    private function now(): int
    {
        return $this->clock?->timestamp() ?? time();
    }
}
