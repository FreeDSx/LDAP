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

use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use PHPUnit\Framework\TestCase;

final class InitialSettingsTest extends TestCase
{
    private const HASH = '{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=';

    private InitialSettings $subject;

    protected function setUp(): void
    {
        $this->subject = new InitialSettings(managerPassword: self::HASH);
    }

    public function test_the_standard_password_policy_is_given_by_default(): void
    {
        self::assertEquals(
            PasswordPolicy::standard(),
            $this->subject->getPasswordPolicy(),
        );
    }

    public function test_a_given_password_policy_takes_the_place_of_the_standard_one(): void
    {
        $policy = new PasswordPolicy();

        $this->subject->setPasswordPolicy($policy);

        self::assertSame(
            $policy,
            $this->subject->getPasswordPolicy(),
        );
    }

    public function test_no_password_policy_can_be_asked_for(): void
    {
        $this->subject->setPasswordPolicy(null);

        self::assertNull($this->subject->getPasswordPolicy());
    }

    public function test_the_manager_has_no_password_by_default(): void
    {
        self::assertNull((new InitialSettings())->getManagerPassword());
    }

    public function test_the_manager_password_can_be_taken_away(): void
    {
        $given = $this->subject->getManagerPassword();

        $this->subject->setManagerPassword(null);

        self::assertSame(
            [self::HASH, null],
            [$given, $this->subject->getManagerPassword()],
        );
    }
}
