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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Initialization\Advisory\CredentialHashFloorAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CredentialHashFloorAdvisoryTest extends TestCase
{
    #[DataProvider('cheapStorageProvider')]
    public function test_it_warns_for_a_scheme_hashing_below_the_minimum_cost(PasswordStorage $storage): void
    {
        self::assertEquals(
            [InitializationWarning::refusesCredentials(ConfigRefusesCredentialsReason::HashBelowFloor)],
            self::advisoryFor($storage)->warnings(),
        );
    }

    /**
     * @return iterable<string, array{PasswordStorage}>
     */
    public static function cheapStorageProvider(): iterable
    {
        yield 'argon2id with too little memory' => [PasswordStorage::argon2id(
            memoryKiB: 8,
            passes: 1,
        )];
        yield 'bcrypt at a low cost' => [PasswordStorage::bcrypt(4)];
        yield 'salted SHA-1' => [PasswordStorage::ssha()];
        yield 'cleartext' => [PasswordStorage::clear()];
    }

    #[DataProvider('strongStorageProvider')]
    public function test_it_does_not_warn_for_a_scheme_at_the_minimum_cost(PasswordStorage $storage): void
    {
        self::assertSame(
            [],
            self::advisoryFor($storage)->warnings(),
        );
    }

    /**
     * @return iterable<string, array{PasswordStorage}>
     */
    public static function strongStorageProvider(): iterable
    {
        yield 'the default argon2id' => [PasswordStorage::argon2id()];
        yield 'the default bcrypt' => [PasswordStorage::bcrypt()];
    }

    private static function advisoryFor(PasswordStorage $storage): CredentialHashFloorAdvisory
    {
        return new CredentialHashFloorAdvisory(
            $storage,
            new CredentialHashFloor(new PasswordHashLimits()),
        );
    }
}
