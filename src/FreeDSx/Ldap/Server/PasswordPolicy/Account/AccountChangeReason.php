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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Account;

/**
 * Why a write changed an account's stored lock.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum AccountChangeReason: string
{
    case Failures = 'failures';
    case Expired = 'expired';
    case Success = 'success';
    case Administrative = 'administrative';
    case PasswordChange = 'password_change';

    /**
     * Why a bind or a forwarded state ended a lockout, from the lock state the write found.
     */
    public static function forUnlockFrom(AccountState $found): self
    {
        return $found === AccountState::LockedOut
            ? self::Success
            : self::Expired;
    }
}
