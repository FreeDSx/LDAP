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

namespace FreeDSx\Ldap\Server\Backend\Auth\Elevation;

use FreeDSx\Ldap\Exception\NodeRefusedException;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Logging\NodeRefusedReason;

/**
 * Whether this server and connection admit a node at all, whatever node it is.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeAdmission
{
    /**
     * @param bool $isReplica Whether this server is a replica, which refuses every node.
     */
    public function __construct(
        private ReplicationConfidentiality $confidentiality,
        private bool $isReplica,
    ) {}

    /**
     * @throws NodeRefusedException
     */
    public function assertAdmits(): void
    {
        if ($this->isReplica) {
            throw new NodeRefusedException(NodeRefusedReason::OnReplica);
        }
        if ($this->confidentiality->isSatisfied()) {
            return;
        }

        throw new NodeRefusedException(NodeRefusedReason::Unprotected);
    }
}
