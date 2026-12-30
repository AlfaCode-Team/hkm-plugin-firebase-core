<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Domain\ValueObjects;

use Plugins\FirebaseCore\Domain\Exceptions\CredentialException;

/**
 * Which Firebase project this is.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * THE PROJECT *NUMBER* IS A SEPARATE FACT, AND APP CHECK NEEDS IT
 * ────────────────────────────────────────────────────────────────────────────
 * Nearly every Firebase API addresses a project by its id — the human string
 * like `my-app-prod`. App Check does not: an App Check token's `aud` is
 * `projects/<projectNumber>` and its `iss` is
 * `https://firebaseappcheck.googleapis.com/<projectNumber>`, where the number is
 * the numeric id like `123456789012`.
 *
 * The number is **not in the service-account JSON**. There is no way to derive
 * it from the id without an API call. So it is configured separately and is
 * optional — absent, everything except App Check token verification works, and
 * that one path refuses with a message naming the variable to set rather than
 * comparing against an empty audience, which would accept any token.
 *
 * Verified: a service-account JSON carries `project_id` and no numeric id —
 * confirmed against the firestore plugin's existing parser, which reads only
 * `project_id`. NOT verified against a live App Check token.
 */
final readonly class Project
{
    private function __construct(
        public string $id,
        public string $number,
        public ?string $tenantId,
    ) {}

    /**
     * @param string $number the numeric project number, or '' when unknown
     * @param ?string $tenantId an Identity Platform tenant, or null for the
     *                          project's own default user pool
     */
    public static function of(string $id, string $number = '', ?string $tenantId = null): self
    {
        $id = trim($id);

        if ($id === '') {
            throw new CredentialException(
                'No Firebase project id. Set FIREBASE_PROJECT_ID, or supply a service-account '
                . 'JSON whose project_id field is populated.',
                'project.resolve',
            );
        }

        // Google's own rule for a project id: 6–30 characters, lowercase
        // letters, digits and hyphens, starting with a letter. Checked because
        // the usual mistake is pasting the *display name* ("My App") or the
        // number, and both produce a 404 from an endpoint built on this value
        // rather than an error about the id.
        if (preg_match('/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/', $id) !== 1) {
            throw new CredentialException(\sprintf(
                'Firebase project id "%s" is not a valid project id. Google requires 6–30 '
                . 'characters: lowercase letters, digits and hyphens, beginning with a letter. '
                . 'The usual cause is pasting the project display name or the project number '
                . 'instead of the id shown in the Firebase console URL.',
                $id,
            ), 'project.resolve');
        }

        $number = trim($number);

        if ($number !== '' && preg_match('/^[0-9]+$/', $number) !== 1) {
            throw new CredentialException(\sprintf(
                'Firebase project number "%s" is not numeric. It is the number shown beside the '
                . 'project id in the Firebase console settings, not the id itself.',
                $number,
            ), 'project.resolve');
        }

        $tenantId = $tenantId === null ? null : trim($tenantId);

        return new self($id, $number, $tenantId === '' ? null : $tenantId);
    }

    /** Whether App Check token verification is possible. */
    public function hasNumber(): bool
    {
        return $this->number !== '';
    }

    /**
     * The project number, or a refusal naming what to set.
     *
     * @throws CredentialException
     */
    public function requireNumber(string $operation): string
    {
        if ($this->number === '') {
            throw new CredentialException(
                'This operation needs the numeric Firebase project number, which is not in the '
                . 'service-account JSON and cannot be derived from the project id. Set '
                . 'FIREBASE_PROJECT_NUMBER — it is shown beside the project id in the Firebase '
                . 'console under Project settings → General.',
                $operation,
            );
        }

        return $this->number;
    }

    /** The same project, scoped to an Identity Platform tenant. */
    public function withTenant(?string $tenantId): self
    {
        return new self($this->id, $this->number, $tenantId === '' ? null : $tenantId);
    }

    /** `projects/<id>`, the resource-name prefix most REST endpoints take. */
    public function resource(): string
    {
        return 'projects/' . $this->id;
    }
}
