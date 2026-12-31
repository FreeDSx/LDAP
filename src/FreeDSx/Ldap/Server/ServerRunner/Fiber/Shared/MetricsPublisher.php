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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared;

use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\MetricObservationInterface;
use FreeDSx\Ldap\Server\Metrics\Store\SharedFileMetricsStore;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskNotStartedException;

/**
 * Has the other processes of a pool see what this one records a moment later.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class MetricsPublisher implements MetricsRecorderInterface
{
    private const DELAY_SECONDS = 0.1;

    private bool $isScheduled = false;

    public function __construct(
        private readonly MetricsRecorderInterface $recorder,
        private readonly SharedFileMetricsStore $store,
        private readonly EventLoopTaskSpawner $tasks,
        private readonly SleeperInterface $sleeper,
    ) {
        $tasks->onLoopEnd($store->publish(...));
    }

    public function record(MetricObservationInterface $observation): void
    {
        $this->recorder->record($observation);

        if (!$this->isScheduled && $this->tasks->isInTask()) {
            $this->schedule();
        }
    }

    /**
     * One write covers everything recorded until then.
     */
    private function schedule(): void
    {
        $this->isScheduled = true;
        try {
            $this->tasks->spawn(function (): void {
                $this->sleeper->sleep(self::DELAY_SECONDS);
                $this->isScheduled = false;
                $this->store->publish();
            });
        } catch (TaskNotStartedException) {
            $this->isScheduled = false;
            // Nothing else would publish this while there is no memory for a task.
            $this->store->publish();
        }
    }
}
