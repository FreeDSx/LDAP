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

namespace FreeDSx\Ldap\Exception;

use FreeDSx\Ldap\Server\Logging\NodeRefusedReason;

/**
 * Thrown when the entry a node authenticated as cannot be used as that node on this server.
 */
class NodeRefusedException extends RuntimeException
{
    public function __construct(public readonly NodeRefusedReason $reason)
    {
        parent::__construct('The node cannot be used on this server.');
    }
}
