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

namespace FreeDSx\Ldap\Sync\Consumer\Readiness;

use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;

/**
 * Forgets where a replica's syncs stood when the server starts as anything else.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncStateInitializer implements DirectoryInitializerInterface
{
    public function __construct(
        private DataSyncMarker $data,
        private SharedSyncState $shared,
        private ReplicationConfig $replication,
    ) {}

    public function initialize(): void
    {
        if ($this->replication->isConsumer()) {
            return;
        }

        $this->data->clear();
        $this->shared->forget();
    }
}
