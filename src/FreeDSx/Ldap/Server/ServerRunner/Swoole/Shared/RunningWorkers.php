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
use Swoole\Atomic\Long;

use function sprintf;

/**
 * The pid each pool worker runs as, kept in shared memory for the master stopping the pool.
 *
 * A worker records its pid when it starts and the negated pid when it finishes, since the pool's own worker list
 * cannot be read in the master without aborting it at exit.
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

    /**
     * The pid of each worker that has started and not finished, by worker id.
     *
     * @return array<int, int>
     */
    public function running(): array
    {
        $running = [];
        foreach ($this->pids as $workerId => $slot) {
            // One read, since a worker finishing between two reads would leave its negated pid here.
            $pid = $slot->get();
            if ($pid > 0) {
                $running[$workerId] = $pid;
            }
        }

        return $running;
    }

    private function pidOf(int $workerId): Long
    {
        return $this->pids[$workerId] ?? throw new RuntimeException(sprintf(
            'No entry was allocated for worker %d.',
            $workerId,
        ));
    }
}
