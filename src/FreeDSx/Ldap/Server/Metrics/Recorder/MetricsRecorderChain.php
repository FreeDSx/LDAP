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

namespace FreeDSx\Ldap\Server\Metrics\Recorder;

use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\MetricObservationInterface;
use FreeDSx\Ldap\Server\Metrics\WorkerScopedMetricsInterface;

use function array_values;

/**
 * Fans every observation out to several recorders, e.g. an in-memory recorder for cn=monitor and a push exporter.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class MetricsRecorderChain implements MetricsRecorderInterface, WorkerScopedMetricsInterface
{
    /**
     * @var list<MetricsRecorderInterface>
     */
    private array $recorders;

    public function __construct(MetricsRecorderInterface ...$recorders)
    {
        $this->recorders = array_values($recorders);
    }

    public function beginWorker(int $workerId): void
    {
        foreach ($this->recorders as $recorder) {
            if (!$recorder instanceof WorkerScopedMetricsInterface) {
                continue;
            }

            $recorder->beginWorker($workerId);
        }
    }

    public function record(MetricObservationInterface $observation): void
    {
        foreach ($this->recorders as $recorder) {
            $recorder->record($observation);
        }
    }
}
