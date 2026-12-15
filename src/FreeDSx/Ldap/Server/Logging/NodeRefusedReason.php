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
}
