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

use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use PHPUnit\Framework\TestCase;

final class AccountStateTest extends TestCase
{
    public function test_only_an_active_account_may_bind(): void
    {
        $allowed = array_filter(
            AccountState::cases(),
            static fn(AccountState $state): bool => $state->allowsBind(),
        );

        self::assertSame(
            [AccountState::Active],
            array_values($allowed),
        );
    }

    public function test_the_first_state_is_the_highest_ranked_one_given(): void
    {
        self::assertSame(
            AccountState::LockedOut,
            AccountState::first(
                AccountState::Idle,
                AccountState::Active,
                AccountState::LockedOut,
                AccountState::NoLongerValid,
            ),
        );
    }

    public function test_the_first_state_of_none_is_active(): void
    {
        self::assertSame(
            AccountState::Active,
            AccountState::first(),
        );
    }
}
