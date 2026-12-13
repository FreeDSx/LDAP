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
use PHPUnit\Framework\Attributes\DataProvider;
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

    /**
     * @return array<string, array{PasswordLockoutRules, bool}>
     */
    public static function actsOnFailuresProvider(): array
    {
        return [
            'neither lockout nor delay' => [
                new PasswordLockoutRules(),
                false,
            ],
            'lockout with a failure limit' => [
                new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
                true,
            ],
            'lockout without a failure limit' => [
                new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 0,
                ),
                false,
            ],
            'a failure limit with lockout off' => [
                new PasswordLockoutRules(
                    enabled: false,
                    maxFailure: 3,
                ),
                false,
            ],
            'a delay without lockout' => [
                new PasswordLockoutRules(
                    minDelay: 2,
                    maxDelay: 8,
                ),
                true,
            ],
            'a minimum delay without a maximum' => [
                new PasswordLockoutRules(
                    minDelay: 2,
                    maxDelay: 0,
                ),
                false,
            ],
        ];
    }

    #[DataProvider('actsOnFailuresProvider')]
    public function test_a_failure_acts_only_under_a_lockout_limit_or_a_delay(
        PasswordLockoutRules $rules,
        bool $acts,
    ): void {
        self::assertSame(
            $acts,
            $rules->actsOnFailures(),
        );
    }
}
