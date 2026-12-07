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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole\Process;

use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\RunningWorkers;

use function array_filter;
use function array_values;
use function getmypid;

use const ARRAY_FILTER_USE_BOTH;
use const SIGKILL;
use const SIGTERM;

/**
 * Stops a pool's workers within the shutdown timeout and reaps each one, since the pool itself reaps only one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerProcesses
{
    private const POLL_SECONDS = 0.05;

    /**
     * How long past its connection drain a worker may take to finish stopping before it is killed.
     */
    private const GRACE_SECONDS = 3.0;

    /**
     * The pid of each worker the master told to stop, by worker id.
     *
     * @var array<int, int>
     */
    private array $stopped = [];

    public function __construct(
        private readonly RunningWorkers $runningWorkers,
        private readonly ProcessControlInterface $processes,
        private readonly SleeperInterface $sleeper,
        private readonly ClockInterface $clock,
        private readonly int $shutdownTimeout,
        private readonly EventLogger $events,
    ) {}

    /**
     * Records, in the worker, the pid the master stops it by.
     */
    public function started(int $workerId): void
    {
        $this->runningWorkers->started(
            $workerId,
            (int) getmypid(),
        );
    }

    /**
     * Records, in the worker, that it has finished stopping.
     */
    public function finished(int $workerId): void
    {
        $this->runningWorkers->finished(
            $workerId,
            (int) getmypid(),
        );
    }

    /**
     * Signals each worker to stop, then kills those still running once the shutdown timeout has passed.
     *
     * The pool reaps nothing while this runs, so no pid it signals can have been reused.
     */
    public function stop(): void
    {
        $this->stopped = $this->runningWorkers->running();
        foreach ($this->stopped as $pid) {
            $this->processes->signal(
                $pid,
                SIGTERM,
            );
        }

        $deadline = $this->now() + $this->shutdownTimeout + self::GRACE_SECONDS;
        $running = $this->stillRunning($this->stopped);
        while ($running !== [] && $this->now() < $deadline) {
            $this->sleeper->sleep(self::POLL_SECONDS);
            $running = $this->stillRunning($running);
        }

        foreach ($running as $workerId => $pid) {
            $this->events->record(
                ServerEvent::ShutdownForced,
                ['worker_id' => $workerId],
            );
            $this->processes->signal(
                $pid,
                SIGKILL,
            );
        }
    }

    /**
     * Reaps the workers the master stopped once the pool has ended, leaving every other child of the process alone.
     */
    public function reap(): void
    {
        if ($this->stopped === []) {
            return;
        }

        $this->processes->reap(
            array_values($this->stopped),
            self::GRACE_SECONDS,
        );
    }

    private function now(): float
    {
        return (float) $this->clock->now()->format('U.u');
    }

    /**
     * @param array<int, int> $pids
     * @return array<int, int>
     */
    private function stillRunning(array $pids): array
    {
        return array_filter(
            $pids,
            fn(
                int $pid,
                int $workerId,
            ): bool => !$this->runningWorkers->hasFinished(
                $workerId,
                $pid,
            ),
            ARRAY_FILTER_USE_BOTH,
        );
    }
}
