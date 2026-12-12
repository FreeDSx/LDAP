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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\WorkerStarts;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;

/**
 * Delays a pool worker whose predecessor in its slot ended soon after starting, since the pool restarts it at once.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class RestartBackoff implements RestartBackoffInterface
{
    /**
     * A worker that ends within this many milliseconds of starting counts as failing to start.
     */
    private const EARLY_END_MILLISECONDS = 10_000;

    private bool $isStopped = false;

    public function __construct(
        private readonly WorkerStarts $starts,
        private readonly ExponentialBackoff $delays,
        private readonly ClockInterface $clock,
        private readonly StoppableSleeperInterface $sleeper,
        private readonly EventLogger $events,
    ) {}

    /**
     * Waits before a worker starts, doubling for each predecessor in a row that ended early, then records its start.
     */
    public function awaitStart(int $workerId): void
    {
        $earlyEnds = $this->earlyEndsBefore($workerId);
        $delay = $this->delayFor($earlyEnds);

        if ($delay > 0.0) {
            $this->sleeper->sleep($delay);
        }

        // Recorded after the wait and before anything is written, since writing may be what ends each worker.
        $this->starts->record(
            $workerId,
            $this->now(),
            $earlyEnds,
        );

        // A stopped worker is shutting down rather than restarting, whatever part of the wait it served.
        if ($delay === 0.0 || $this->isStopped) {
            return;
        }

        $this->reportDelay(
            $workerId,
            $earlyEnds,
            $delay,
        );
    }

    public function stop(): void
    {
        $this->isStopped = true;
        $this->sleeper->stop();
    }

    private function reportDelay(
        int $workerId,
        int $earlyEnds,
        float $delay,
    ): void {
        $this->events->record(
            ServerEvent::ProcessRestartDelayed,
            [
                'worker_id' => $workerId,
                EventContext::CONSECUTIVE_FAILURES => $earlyEnds,
                EventContext::BACKOFF_SECONDS => $delay,
            ],
        );
    }

    /**
     * How many workers in a row the slot started that ended early, counting the one just ended.
     */
    private function earlyEndsBefore(int $workerId): int
    {
        $lastStartedAt = $this->starts->lastStartedAt($workerId);
        $endedEarly = $lastStartedAt > 0 && $this->now() - $lastStartedAt < self::EARLY_END_MILLISECONDS;

        return $endedEarly
            ? $this->starts->earlyEnds($workerId) + 1
            : 0;
    }

    private function delayFor(int $earlyEnds): float
    {
        return $earlyEnds === 0
            ? 0.0
            : $this->delays->delayFor($earlyEnds);
    }

    /**
     * The current time in milliseconds.
     */
    private function now(): int
    {
        return (int) ((float) $this->clock->now()->format('U.u') * 1000);
    }
}
