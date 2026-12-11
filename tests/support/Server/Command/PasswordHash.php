<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Config\PasswordStorage;

/**
 * The scheme a test server hashes new passwords with, argon2 being the server's own default.
 */
enum PasswordHash: string
{
    case Argon2 = 'argon2';

    case Bcrypt = 'bcrypt';

    case Ssha = 'ssha';

    public function storage(): PasswordStorage
    {
        return match ($this) {
            self::Argon2 => PasswordStorage::argon2id(),
            self::Bcrypt => PasswordStorage::bcrypt(),
            self::Ssha => PasswordStorage::ssha(),
        };
    }
}
