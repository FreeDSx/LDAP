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

namespace Tests\Support\FreeDSx\Ldap\Server\Metrics;

use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Rollup\StoredMetricsDeltas;
use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;

/**
 * One process's metrics as the forking runner wires them: a recorder and its deltas over one store.
 */
final class StoredMetrics
{
    public readonly StoredMetricsRecorder $recorder;

    public readonly StoredMetricsDeltas $deltas;

    public function __construct()
    {
        $store = new ArrayMetricsStore();
        $this->recorder = new StoredMetricsRecorder($store);
        $this->deltas = new StoredMetricsDeltas(
            $store,
            $this->recorder,
        );
    }

    public function rollup(): MetricsRollupCoordinator
    {
        return new MetricsRollupCoordinator($this->deltas);
    }
}
