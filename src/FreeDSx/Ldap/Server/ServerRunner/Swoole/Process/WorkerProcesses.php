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

use function abs;
use function array_flip;
use function array_intersect_key;
use function array_values;
use function getmypid;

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
     * The pid each slot last held for the workers the master waits on, by worker id.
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
     * Read in the worker before it records its start, while its slot still holds what the previous process left.
     */
    public function previousWasLost(int $workerId): bool
    {
        return ($this->runningWorkers->slots()[$workerId] ?? 0) > 0;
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
     * Signals each worker found running in one read of the slots, returning every worker yet to finish.
     *
     * @return list<int>
     */
    private function signalRunningWorkers(): array
    {
        $this->stopped = [];
        $waiting = [];

        foreach ($this->runningWorkers->slots() as $workerId => $pid) {
            if ($pid < 0) {
                continue;
            }
            $waiting[] = $workerId;
            if ($pid === 0) {
                continue;
            }
            $this->stopped[$workerId] = $pid;
            $this->processes->signal(
                $pid,
                SIGTERM,
            );
        }

        return $waiting;
    }

    /**
     * Waits for each worker's slot to record a finish, returning the pid of each still running at the deadline.
     *
     * @param list<int> $waiting
     * @return array<int, int>
     */
    private function awaitFinish(
        array $waiting,
        float $deadline,
    ): array {
        $waiting = $this->followUnfinished($waiting);

        while ($waiting !== [] && $this->now() < $deadline) {
            $this->sleeper->sleep(self::POLL_SECONDS);
            $waiting = $this->followUnfinished($waiting);
        }

        return array_intersect_key(
            $this->stopped,
            array_flip($waiting),
        );
    }

    /**
     * Returns the workers yet to finish, tracking each slot's current pid to follow an abrupt end to its replacement.
     *
     * @param list<int> $workerIds
     * @return list<int>
     */
    private function followUnfinished(array $workerIds): array
    {
        $slots = $this->runningWorkers->slots();
        $unfinished = [];

        foreach ($workerIds as $workerId) {
            $pid = $slots[$workerId];
            if ($pid !== 0) {
                $this->stopped[$workerId] = abs($pid);
            }
            if ($this->isUnfinished($pid)) {
                $unfinished[] = $workerId;
            }
        }

        return $unfinished;
    }

    /**
     * A worker that ended abruptly stays unreaped while the pool stops, leaving its slot no replacement to wait for.
     */
    private function isUnfinished(int $slot): bool
    {
        return $slot === 0
            || ($slot > 0 && !$this->processes->isZombie($slot));
    }

    private function now(): float
    {
        return (float) $this->clock->now()->format('U.u');
    }
}
