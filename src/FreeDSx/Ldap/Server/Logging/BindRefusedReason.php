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

namespace FreeDSx\Ldap\Server\Logging;

use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;

/**
 * Why the state of an account or its password refused a bind, or the old password of a password change.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum BindRefusedReason: string
{
    case Disabled = 'disabled';

    case LockedOut = 'locked_out';

    case NotYetValid = 'not_yet_valid';

    case NoLongerValid = 'no_longer_valid';

    case Idle = 'idle';

    /**
     * The password was correct but has expired, with no grace logins left.
     */
    case Expired = 'expired';

    /**
     * The reason an account state refuses a bind, or null when it does not.
     */
    public static function forState(AccountState $state): ?self
    {
        return match ($state) {
            AccountState::Disabled => self::Disabled,
            AccountState::LockedOut => self::LockedOut,
            AccountState::NotYetValid => self::NotYetValid,
            AccountState::NoLongerValid => self::NoLongerValid,
            AccountState::Idle => self::Idle,
            AccountState::Active => null,
        };
    }
}
