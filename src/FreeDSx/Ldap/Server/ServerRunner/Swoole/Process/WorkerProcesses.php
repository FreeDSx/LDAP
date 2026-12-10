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

use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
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
class WorkerProcesses implements WorkerStartRecorderInterface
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
     * Records, in the worker, the pid the master stops it by, returning false when the pool was already stopping.
     */
    public function recordStart(int $workerId): bool
    {
        $this->runningWorkers->started(
            $workerId,
            (int) getmypid(),
        );

        // Read after recording: the master's single read of the slots then either finds this pid or follows the mark.
        return !$this->runningWorkers->isStopping();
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
        // Marked before the slots are read: a worker recording its pid afterwards sees the mark and stops by itself.
        $this->runningWorkers->markStopping();

        $running = $this->awaitFinish(
            $this->signalRunningWorkers(),
            $this->now() + $this->shutdownTimeout + self::GRACE_SECONDS,
        );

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

    /**
     * Signals each worker found running in one read of the slots, returning those found yet to start.
     *
     * @return list<int>
     */
    private function signalRunningWorkers(): array
    {
        $this->stopped = [];
        $late = [];

        foreach ($this->runningWorkers->slots() as $workerId => $pid) {
            if ($pid === 0) {
                $late[] = $workerId;

                continue;
            }
            if ($pid < 0) {
                continue;
            }
            $this->stopped[$workerId] = $pid;
            $this->processes->signal(
                $pid,
                SIGTERM,
            );
        }

        return $late;
    }

    /**
     * Waits for the stopped workers and any starting late to finish, returning those still running at the deadline.
     *
     * @param list<int> $late Workers that had not recorded a pid when the pool began stopping.
     * @return array<int, int>
     */
    private function awaitFinish(
        array $late,
        float $deadline,
    ): array {
        $running = $this->stillRunning($this->stopped);

        while (($running !== [] || $late !== []) && $this->now() < $deadline) {
            $this->sleeper->sleep(self::POLL_SECONDS);
            $late = $this->joinLateStarters($late);
            $running = $this->stillRunning($this->stopped);
        }

        return $running;
    }

    /**
     * Counts each late worker that has since recorded its pid among those stopped, returning the ones yet to start.
     *
     * @param list<int> $late
     * @return list<int>
     */
    private function joinLateStarters(array $late): array
    {
        $yetToStart = [];
        foreach ($late as $workerId) {
            $pid = $this->runningWorkers->startedPid($workerId);

            if ($pid === null) {
                $yetToStart[] = $workerId;

                continue;
            }
            $this->stopped[$workerId] = $pid;
        }

        return $yetToStart;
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
