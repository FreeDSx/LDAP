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

namespace Tests\Performance\FreeDSx\Ldap\Workload;

use Tests\Performance\FreeDSx\Ldap\Config;
use Tests\Performance\FreeDSx\Ldap\Stats\StatsCollector;
use Tests\Performance\FreeDSx\Ldap\Workload\Mix\WorkloadMix;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationContext;
use Tests\Performance\FreeDSx\Ldap\Workload\Operation\OperationRegistry;

/**
 * Builds a worker with its own ops and the state they share.
 */
final readonly class WorkerFactory
{
    public function __construct(
        private Config $config,
        private WorkloadMix $mix,
        private Connector $connector,
    ) {}

    public function create(
        int $workerId,
        StatsCollector $stats,
    ): Worker {
        return new Worker(
            mix: $this->mix,
            operations: OperationRegistry::build(OperationContext::forWorker(
                $workerId,
                $this->config,
                $this->connector,
            )),
            connector: $this->connector,
            stats: $stats,
            opsCap: $this->config->run->ops,
        );
    }
}
