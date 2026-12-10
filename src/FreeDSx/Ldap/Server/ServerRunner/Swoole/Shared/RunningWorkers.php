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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared;

use FreeDSx\Ldap\Exception\RuntimeException;
use Swoole\Atomic;
use Swoole\Atomic\Long;

use function abs;
use function sprintf;

/**
 * The pid each pool worker runs as, kept in shared memory for the master stopping the pool.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class RunningWorkers
{
    /**
     * @var array<int, Long>
     */
    private readonly array $pids;

    private readonly Atomic $stopping;

    /**
     * Must be built before a pool forks, so the master sees what every worker records.
     */
    public function __construct(int $workers)
    {
        $pids = [];
        for ($workerId = 0; $workerId < $workers; $workerId++) {
            $pids[$workerId] = new Long();
        }
        $this->pids = $pids;
        $this->stopping = new Atomic();
    }

    /**
     * Records, in the master, that the pool is stopping, for a worker that starts too late to be signalled.
     */
    public function markStopping(): void
    {
        // A compare-and-set is a full barrier, keeping this store ahead of the master's later reads of the slots.
        $this->stopping->cmpset(
            0,
            1,
        );
    }

    public function isStopping(): bool
    {
        // A compare-and-set is a full barrier, keeping this read behind the pid the worker has just recorded.
        return $this->stopping->cmpset(
            1,
            1,
        );
    }

    /**
     * Each worker's slot, read once: its pid while it runs, 0 before it starts, and its negated pid once it finishes.
     *
     * @return array<int, int>
     */
    public function slots(): array
    {
        $slots = [];
        foreach ($this->pids as $workerId => $slot) {
            $slots[$workerId] = $slot->get();
        }

        return $slots;
    }

    /**
     * The pid the worker recorded, whether or not it has finished since, or null when it has not started.
     */
    public function startedPid(int $workerId): ?int
    {
        $pid = $this->pidOf($workerId)->get();

        return $pid === 0
            ? null
            : abs($pid);
    }

    public function started(
        int $workerId,
        int $pid,
    ): void {
        $this->pidOf($workerId)->set($pid);
    }

    /**
     * Records the finish only while the worker still holds this pid, so a late predecessor never marks its replacement.
     */
    public function finished(
        int $workerId,
        int $pid,
    ): void {
        $this->pidOf($workerId)->cmpset(
            $pid,
            -$pid,
        );
    }

    public function hasFinished(
        int $workerId,
        int $pid,
    ): bool {
        return $this->pidOf($workerId)->get() === -$pid;
    }

    private function pidOf(int $workerId): Long
    {
        return $this->pids[$workerId] ?? throw new RuntimeException(sprintf(
            'No entry was allocated for worker %d.',
            $workerId,
        ));
    }
}
