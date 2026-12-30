<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Domain\ValueObjects;

/**
 * A Firebase emulator, and the environment variable that points at it.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE VARIABLE NAMES ARE NOT A PATTERN, AND GUESSING ONE COSTS AN AFTERNOON
 * ────────────────────────────────────────────────────────────────────────────
 * Firestore's is `FIRESTORE_EMULATOR_HOST` — no `FIREBASE_` prefix. Auth's is
 * `FIREBASE_AUTH_EMULATOR_HOST` — with one. Pub/Sub's is `PUBSUB_EMULATOR_HOST`,
 * which is a Google Cloud variable rather than a Firebase one and predates the
 * Firebase emulator suite entirely.
 *
 * These names are a contract with the `firebase emulators:start` tooling, which
 * exports them into the process it spawns. Inventing a consistent set would
 * mean the emulator suite sets variables this plugin does not read, so the
 * inconsistency is preserved deliberately.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * AN EMULATOR TAKES NO CREDENTIAL
 * ────────────────────────────────────────────────────────────────────────────
 * Every Firebase emulator accepts the literal bearer token `owner` and verifies
 * nothing. That is the point of it, and it is also why a production deployment
 * that accidentally has one of these variables set is a total authentication
 * bypass — requests go over plain HTTP to a host of the variable's choosing.
 * {@see \Plugins\FirebaseCore\Infrastructure\FirebaseApp} refuses to boot with
 * any of these set when the environment is production.
 */
enum EmulatorTarget: string
{
    case Firestore = 'FIRESTORE_EMULATOR_HOST';
    case Auth      = 'FIREBASE_AUTH_EMULATOR_HOST';
    case Database  = 'FIREBASE_DATABASE_EMULATOR_HOST';
    case Storage   = 'FIREBASE_STORAGE_EMULATOR_HOST';
    case PubSub    = 'PUBSUB_EMULATOR_HOST';

    /** The bearer token every emulator accepts in place of a real one. */
    public const OWNER_TOKEN = 'owner';

    /** The product name, for a message an operator reads. */
    public function label(): string
    {
        return match ($this) {
            self::Firestore => 'Cloud Firestore',
            self::Auth      => 'Firebase Authentication',
            self::Database  => 'Realtime Database',
            self::Storage   => 'Cloud Storage',
            self::PubSub    => 'Cloud Pub/Sub',
        };
    }
}
