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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\FileReplicationCheckpoint;

/**
 * A replica's checkpoint file can be read and replaced, or the replica can neither resume from nor record its progress.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicaCheckpointRequirement implements RequirementInterface
{
    public function __construct(private ConsumerConfig $consumer) {}

    /**
     * @throws FileException
     */
    public function assertMet(): void
    {
        $checkpoint = $this->consumer->getCheckpoint();

        if ($checkpoint instanceof FileReplicationCheckpoint) {
            $checkpoint->assertUsable();
        }
    }
}
