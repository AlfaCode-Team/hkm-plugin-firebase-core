<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Domain\ValueObjects;

/**
 * An OAuth2 scope a Firebase product needs.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHY THIS IS AN ENUM AND NOT A STRING, AND WHY NOT `cloud-platform`
 * ────────────────────────────────────────────────────────────────────────────
 * The convenient thing is to mint one `cloud-platform` token and use it for
 * everything. It works, and it is wrong: `cloud-platform` is "view and manage
 * your data across Google Cloud Platform services" — every bucket, every
 * database, Compute Engine. A document store that is compromised should not be
 * able to delete a VM.
 *
 * So a token is minted per scope, and the scope is chosen by the product. The
 * enum exists so that choice is made once, here, by name, rather than by each
 * plugin pasting a URL — which is how `hkm-plugin-push` and `hkm-plugin-firestore`
 * came to hold two separate copies of this decision.
 *
 * A token is cached per scope SET, not per product: two products asking for the
 * same scope share one token and one network round trip.
 *
 * NOT VERIFIED: these strings come from each product's published REST reference.
 * No token has been minted against them from this plugin. A wrong scope fails
 * closed — Google answers 403 with `PERMISSION_DENIED` naming the missing
 * scope — so the failure mode is loud, but it is a failure at first use.
 */
enum Scope: string
{
    /** Cloud Firestore and Datastore. */
    case Datastore = 'https://www.googleapis.com/auth/datastore';

    /** Firebase Cloud Messaging, the HTTP v1 send endpoint. */
    case Messaging = 'https://www.googleapis.com/auth/firebase.messaging';

    /** Realtime Database REST access. Pairs with {@see self::UserInfoEmail}. */
    case Database = 'https://www.googleapis.com/auth/firebase.database';

    /** Remote Config template read and publish. */
    case RemoteConfig = 'https://www.googleapis.com/auth/firebase.remoteconfig';

    /** Identity Toolkit: user management, custom tokens, session cookies. */
    case IdentityToolkit = 'https://www.googleapis.com/auth/identitytoolkit';

    /** Cloud Storage objects, read and write. */
    case Storage = 'https://www.googleapis.com/auth/devstorage.full_control';

    /** Cloud Storage objects, read only. */
    case StorageReadOnly = 'https://www.googleapis.com/auth/devstorage.read_only';

    /** Firebase project administration: App Check, project settings. */
    case Firebase = 'https://www.googleapis.com/auth/firebase';

    /**
     * The caller's own email address.
     *
     * Required alongside {@see self::Database}: the Realtime Database REST API
     * identifies the caller by email, and a token without this scope is
     * accepted by the token endpoint and then refused by the database.
     */
    case UserInfoEmail = 'https://www.googleapis.com/auth/userinfo.email';

    /**
     * Everything.
     *
     * Needed for exactly one thing here: the IAM Credentials API, used to sign
     * a blob when there is no private key to sign with (Cloud Run, GKE with
     * Workload Identity). {@see \Plugins\FirebaseCore\Infrastructure\Token\IamSigner}.
     * Do not reach for it otherwise.
     */
    case CloudPlatform = 'https://www.googleapis.com/auth/cloud-platform';

    /**
     * The scopes this product needs, as a set.
     *
     * Returned sorted and de-duplicated so that the cache key derived from a
     * set is stable regardless of the order a caller listed them in.
     *
     * @param self ...$scopes
     *
     * @return list<string>
     */
    public static function set(self ...$scopes): array
    {
        $values = array_map(static fn(self $s): string => $s->value, $scopes);
        $values = array_values(array_unique($values));

        sort($values);

        return $values;
    }

    /** The space-delimited form the token endpoint's `scope` parameter takes. */
    public static function delimit(array $scopes): string
    {
        return implode(' ', $scopes);
    }
}
