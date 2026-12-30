<?php

declare(strict_types=1);

namespace Plugins\FirebaseCore\Domain\Exceptions;

/**
 * A credential could not be found, read, parsed, or used to sign.
 *
 * This is the failure an operator hits first and most often, so every throw
 * site is expected to name which of the Application Default Credentials steps
 * was tried and what it found. "Unable to create an API client without
 * credentials" is the kind of message this class exists to avoid: it is true,
 * and it does not tell you that GOOGLE_APPLICATION_CREDENTIALS pointed at a
 * path that does not exist.
 */
final class CredentialException extends FirebaseException
{
}
