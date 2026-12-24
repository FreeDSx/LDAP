<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage;

use FreeDSx\Ldap\Server\Config\PasswordStorage;

/**
 * Storage scheme used by {@see PasswordStorageService} when encoding a new password.
 */
enum PasswordStorageScheme: string
{
    case Ssha = '{SSHA}';
    case Bcrypt = '{BCRYPT}';
    case Argon2 = '{ARGON2}';
    case Clear = '{CLEAR}';
    case ScramSha256 = '{SCRAM-SHA-256}';

    /**
     * What a password policy names the scheme by.
     */
    public function policyName(): string
    {
        return match ($this) {
            self::Argon2 => 'argon2id',
            self::Bcrypt => 'bcrypt',
            self::Ssha => 'ssha',
            self::Clear => 'clear',
            self::ScramSha256 => 'scram-sha-256',
        };
    }

    /**
     * The storage a password policy selecting this scheme hashes with, when it is not the configured one.
     */
    public function defaultStorage(): PasswordStorage
    {
        return match ($this) {
            self::Argon2 => PasswordStorage::argon2id(),
            self::Bcrypt => PasswordStorage::bcrypt(),
            self::Ssha => PasswordStorage::ssha(),
            self::Clear => PasswordStorage::clear(),
            self::ScramSha256 => PasswordStorage::scramSha256(),
        };
    }
}
