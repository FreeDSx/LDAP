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

/**
 * Forgets a completed data sync whenever the server starts as anything but a replica, as its tree may then diverge.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class DataSyncMarkerInitializer implements DirectoryInitializerInterface
{
    public function __construct(
        private DataSyncMarker $marker,
        private ReplicationConfig $replication,
    ) {}

    public function initialize(): void
    {
        if (!$this->replication->isConsumer()) {
            $this->marker->clear();
        }
    }
}
