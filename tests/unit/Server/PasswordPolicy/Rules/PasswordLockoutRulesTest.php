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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Rules;

use DateTimeImmutable;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use PHPUnit\Framework\TestCase;

final class PasswordLockoutRulesTest extends TestCase
{
    private const LOCKED_AT = '2026-05-20T12:00:00Z';

    public function test_a_lock_without_a_duration_stays_in_force(): void
    {
        self::assertTrue((new PasswordLockoutRules(duration: 0))->isLockInForce(
            new DateTimeImmutable(self::LOCKED_AT),
            new DateTimeImmutable('2026-05-21T12:00:00Z'),
        ));
    }

    public function test_a_lock_is_in_force_until_its_duration_has_passed(): void
    {
        self::assertTrue((new PasswordLockoutRules(duration: 60))->isLockInForce(
            new DateTimeImmutable(self::LOCKED_AT),
            new DateTimeImmutable('2026-05-20T12:00:59Z'),
        ));
    }

    public function test_a_lock_lapses_once_its_duration_has_passed(): void
    {
        self::assertFalse((new PasswordLockoutRules(duration: 60))->isLockInForce(
            new DateTimeImmutable(self::LOCKED_AT),
            new DateTimeImmutable('2026-05-20T12:01:00Z'),
        ));
    }

    public function test_a_lock_set_after_the_instant_is_in_force_at_it(): void
    {
        self::assertTrue((new PasswordLockoutRules(duration: 60))->isLockInForce(
            new DateTimeImmutable(self::LOCKED_AT),
            new DateTimeImmutable('2026-05-20T11:59:00Z'),
        ));
    }
}
