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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Replica\Acknowledgement;

/**
 * What the primary did with a replica's forwarded password-policy state.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ForwardOutcome
{
    case Merged;

    case NoPolicy;

    case NotApplied;

    /**
     * Whether the entry the replica later receives is the primary's verdict on the forward, which a skipped entry is not.
     */
    public function isDecidedByEntry(): bool
    {
        return $this !== self::NotApplied;
    }
}
