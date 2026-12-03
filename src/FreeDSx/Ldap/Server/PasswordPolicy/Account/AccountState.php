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

use function in_array;

/**
 * Whether an account may attempt a bind, and why not, with each case outranking the cases after it.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum AccountState: string
{
    case Disabled = 'disabled';
    case LockedOut = 'locked_out';
    case NotYetValid = 'not_yet_valid';
    case NoLongerValid = 'no_longer_valid';
    case Idle = 'idle';
    case Active = 'active';

    public function allowsBind(): bool
    {
        return $this === self::Active;
    }

    /**
     * The state that outranks the others given, or active when none refuses.
     */
    public static function first(self ...$states): self
    {
        foreach (self::cases() as $case) {
            if (in_array($case, $states, true)) {
                return $case;
            }
        }

        return self::Active;
    }
}
