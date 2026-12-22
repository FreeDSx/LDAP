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
 * Why a server refused a node's bind or ended its session.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum NodeRefusedReason: string
{
    /**
     * No node is registered at the entry any longer.
     */
    case Removed = 'removed';

    /**
     * The node's registration or passwords differ from those its session authenticated with.
     */
    case Changed = 'changed';

    /**
     * A password stored for the node hashes below this server's minimum costs.
     */
    case BelowFloor = 'below_floor';

    /**
     * This server is a replica, which no node binds to.
     */
    case OnReplica = 'on_replica';

    /**
     * The node bound over a connection that the provider's replication confidentiality does not accept.
     */
    case Unprotected = 'unprotected';

    /**
     * The node's entry is disabled, or its disable or validity window cannot be read.
     */
    case Disabled = 'disabled';

    /**
     * The node's entry is not valid until its pwdStartTime.
     */
    case NotYetValid = 'not_yet_valid';

    /**
     * The node's entry stopped being valid at its pwdEndTime.
     */
    case NoLongerValid = 'no_longer_valid';

    /**
     * The refusal an account state of the node's own entry gives, or null when the state refuses nothing.
     */
    public static function forState(AccountState $state): ?self
    {
        return match ($state) {
            AccountState::Disabled => self::Disabled,
            AccountState::NotYetValid => self::NotYetValid,
            AccountState::NoLongerValid => self::NoLongerValid,
            default => null,
        };
    }
}
