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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Account;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class AccountStateChangeTest extends TestCase
{
    private const DN = 'cn=foo,dc=example,dc=com';

    private const LOCKED = '20260520110000Z';

    private const RELOCKED = '20260520120000Z';

    /**
     * @return array<string, array{list<string>, list<string>, bool, bool}>
     */
    public static function storedLockProvider(): array
    {
        return [
            'a lockout begun' => [
                [],
                [self::LOCKED],
                true,
                false,
            ],
            'a lockout replaced with another' => [
                [self::LOCKED],
                [self::RELOCKED],
                true,
                false,
            ],
            'a lockout ended' => [
                [self::LOCKED],
                [],
                false,
                true,
            ],
            'a lockout kept' => [
                [self::LOCKED],
                [self::LOCKED],
                false,
                false,
            ],
            'a lockout kept spelled with a fraction' => [
                [self::LOCKED],
                ['20260520110000.000000Z'],
                false,
                false,
            ],
            'a lockout kept in another order' => [
                [
                    self::LOCKED,
                    self::RELOCKED,
                ],
                [
                    self::RELOCKED,
                    self::LOCKED,
                ],
                false,
                false,
            ],
            'no lock either side' => [
                [],
                [],
                false,
                false,
            ],
            'a disable begun' => [
                [],
                [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                false,
                false,
            ],
            'a lockout ended on an account left disabled' => [
                [
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                    self::LOCKED,
                ],
                [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                false,
                false,
            ],
            'a lockout begun on an account left disabled' => [
                [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                [
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                    self::LOCKED,
                ],
                false,
                false,
            ],
        ];
    }

    /**
     * @param list<string> $before
     * @param list<string> $after
     */
    #[DataProvider('storedLockProvider')]
    public function test_a_change_is_told_from_the_lock_values_found_and_stored(
        array $before,
        array $after,
        bool $locksOut,
        bool $unlocks,
    ): void {
        $change = new AccountStateChange(
            $before,
            $after,
            AccountChangeReason::Failures,
            AccountChangeReason::Expired,
        );

        self::assertSame(
            [
                $locksOut,
                $unlocks,
            ],
            [
                $change->locksOut(),
                $change->unlocks(),
            ],
        );
    }

    /**
     * @return array<string, array{list<string>, list<string>, bool, bool}>
     */
    public static function storedDisableProvider(): array
    {
        return [
            'a disable begun' => [
                [],
                [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                true,
                false,
            ],
            'a disable replacing a lockout' => [
                [self::LOCKED],
                [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                true,
                false,
            ],
            'a disable ended' => [
                [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                [],
                false,
                true,
            ],
            'a disable kept' => [
                [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                [PasswordPolicyOid::PERMANENT_LOCK_SENTINEL],
                false,
                false,
            ],
        ];
    }

    /**
     * @param list<string> $before
     * @param list<string> $after
     */
    #[DataProvider('storedDisableProvider')]
    public function test_a_disable_or_an_enable_is_told_from_the_lock_values_found_and_stored(
        array $before,
        array $after,
        bool $disables,
        bool $enables,
    ): void {
        $change = new AccountStateChange(
            $before,
            $after,
            AccountChangeReason::Administrative,
            AccountChangeReason::Administrative,
        );

        self::assertSame(
            [
                $disables,
                $enables,
            ],
            [
                $change->disables(),
                $change->enables(),
            ],
        );
    }

    public function test_a_captured_write_that_stored_nothing_made_no_change(): void
    {
        $capture = AccountStateChange::capture();
        $capture->found(Entry::fromArray(
            self::DN,
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME => [self::LOCKED]],
        ));

        self::assertNull(AccountStateChange::fromCapture(
            $capture,
            AccountChangeReason::Failures,
            AccountChangeReason::Expired,
        ));
    }
}
