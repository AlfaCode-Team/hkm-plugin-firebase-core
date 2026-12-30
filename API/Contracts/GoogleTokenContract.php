<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\API\Contracts;

use Plugins\FirebaseCore\Domain\ValueObjects\Scope;

/**
 * Mints and caches OAuth2 access tokens for Google APIs.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * ONE TOKEN PER SCOPE SET, SHARED ACROSS PRODUCTS
 * ────────────────────────────────────────────────────────────────────────────
 * Firestore and FCM need different scopes and therefore different tokens. Two
 * Firestore repositories in one request need the same scope and therefore the
 * same token, and must not mint two. The implementation keys its cache on the
 * sorted scope set for exactly that reason, which is why {@see Scope::set()}
 * sorts.
 *
 * An implementation is expected to use the kernel's `CachePort` when one is
 * bound, so a token survives between requests under PHP-FPM — without it every
 * request pays an extra round trip to `oauth2.googleapis.com` before doing any
 * work, which on a cold connection is most of the request.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THIS IS A PUBLISHED CONTRACT, SO IT TAKES PRIMITIVES
 * ────────────────────────────────────────────────────────────────────────────
 * Scope values are passed as a `list<string>` rather than as the enum, because
 * a consuming plugin may need a scope this enum does not name yet, and a
 * contract that can only express the scopes core happens to know about would
 * have to be versioned every time Google adds a product. {@see Scope::set()}
 * is the convenient way to build the list.
 */
interface GoogleTokenContract
{
    /**
     * A bearer token valid for this scope set.
     *
     * Returns a cached token when one is still usable, allowing for an expiry
     * margin; mints a new one otherwise. Implementations must treat an empty
     * scope list as an error rather than minting an unscoped token.
     *
     * @param list<string> $scopes
     *
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\TokenException      the token could not be minted
     * @throws \Plugins\FirebaseCore\Domain\Exceptions\CredentialException no usable credential
     */
    public function token(array $scopes): string;

    /**
     * The same, as a complete `Authorization` header value.
     *
     * @param list<string> $scopes
     */
    public function header(array $scopes): string;

    /**
     * Discard the cached token for this scope set.
     *
     * Called after a 401, so the next attempt mints afresh rather than
     * re-sending a token the server has already refused. A 401 from Google
     * when the token was believed current means the service account was
     * deleted, its key was revoked, or the clock is wrong — retrying once with
     * a fresh token distinguishes the transient case from those.
     *
     * @param list<string> $scopes an empty list discards every cached token
     */
    public function forget(array $scopes = []): void;

    /**
     * Whether tokens survive beyond this process.
     *
     * False means no `CachePort` was bound and each process mints its own. Used
     * by `hkm doctor`-style reporting, and worth surfacing: it is the
     * difference between one token exchange an hour and one per request.
     */
    public function isShared(): bool;
}
