<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

/**
 * The password policy a test server applies to every account without one of its own.
 */
enum PasswordPolicyMode: string
{
    case None = 'none';

    /**
     * Lockout on with no failure threshold, recording every bind's outcome without ever locking an account.
     */
    case Lockout = 'lockout';

    /**
     * The policy a server applies when it is configured with none.
     */
    case Standard = 'standard';
}
