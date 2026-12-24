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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use PHPUnit\Framework\TestCase;

final class PasswordSettingsTest extends TestCase
{
    public function test_an_entry_holds_one_password_of_the_servers_own_hashing_by_default(): void
    {
        $subject = new PasswordSettings();

        self::assertSame(
            [
                false,
                false,
                1,
                60,
            ],
            [
                $subject->isAllowPreHashedPasswords(),
                $subject->isReportAccountLock(),
                $subject->getMaxPasswordValues(),
                $subject->getLastSuccessPrecision(),
            ],
        );
    }

    public function test_a_password_value_limit_below_one_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The password value limit must be at least 1.');

        // @phpstan-ignore argument.type
        new PasswordSettings(maxPasswordValues: 0);
    }

    public function test_a_negative_last_success_precision_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The last success precision must be 0 or more seconds.');

        // @phpstan-ignore argument.type
        new PasswordSettings(lastSuccessPrecision: -1);
    }
}
