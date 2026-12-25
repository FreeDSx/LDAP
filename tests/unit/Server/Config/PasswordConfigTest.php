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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\PasswordPolicy\QualityCheck\DefaultPasswordQualityChecker;
use FreeDSx\Ldap\Server\PasswordPolicy\QualityCheck\PasswordQualityCheckerInterface;
use PHPUnit\Framework\TestCase;

final class PasswordConfigTest extends TestCase
{
    private PasswordConfig $subject;

    protected function setUp(): void
    {
        $this->subject = new PasswordConfig();
    }

    public function test_new_passwords_are_hashed_with_argon2id_at_7_mib_and_five_passes_by_default(): void
    {
        $hashing = $this->subject->getStorage();

        self::assertSame(
            [
                PasswordStorageScheme::Argon2,
                7168,
                5,
                1,
            ],
            [
                $hashing->getScheme(),
                $hashing->getArgon2Memory(),
                $hashing->getArgon2Passes(),
                $hashing->getArgon2Threads(),
            ],
        );
    }

    public function test_the_hashing_given_to_the_constructor_is_retained(): void
    {
        $hashing = PasswordStorage::ssha();

        self::assertSame(
            $hashing,
            (new PasswordConfig(storage: $hashing))->getStorage(),
        );
    }

    public function test_setting_the_hashing_is_round_tripped(): void
    {
        $hashing = PasswordStorage::ssha();

        $this->subject->setStorage($hashing);

        self::assertSame(
            $hashing,
            $this->subject->getStorage(),
        );
    }

    public function test_the_quality_checker_defaults_to_the_built_in_checker(): void
    {
        self::assertInstanceOf(
            DefaultPasswordQualityChecker::class,
            $this->subject->getQualityChecker(),
        );
    }

    public function test_setting_the_quality_checker_is_round_tripped(): void
    {
        $checker = $this->createMock(PasswordQualityCheckerInterface::class);

        $this->subject->setQualityChecker($checker);

        self::assertSame(
            $checker,
            $this->subject->getQualityChecker(),
        );
    }
}
