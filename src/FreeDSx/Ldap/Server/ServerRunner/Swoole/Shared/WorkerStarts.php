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
 * When each pool worker slot last started a worker, and how many of its workers in a row ended soon after starting.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerStarts
{
    /**
     * @var array<int, Long>
     */
    private readonly array $startedAt;

    /**
     * @var array<int, Long>
     */
    private readonly array $earlyEnds;

    /**
     * Must be built before a pool forks, for each worker to read what the one before it in its slot recorded.
     */
    public function __construct(int $workers)
    {
        $startedAt = [];
        $earlyEnds = [];
        for ($workerId = 0; $workerId < $workers; $workerId++) {
            $startedAt[$workerId] = new Long();
            $earlyEnds[$workerId] = new Long();
        }
        $this->startedAt = $startedAt;
        $this->earlyEnds = $earlyEnds;
    }

    /**
     * The millisecond timestamp the slot last started a worker at, or 0 when it never has.
     */
    public function lastStartedAt(int $workerId): int
    {
        return $this->slotOf(
            $this->startedAt,
            $workerId,
        )->get();
    }

    /**
     * How many workers in a row the slot started that ended soon after starting.
     */
    public function earlyEnds(int $workerId): int
    {
        return $this->slotOf(
            $this->earlyEnds,
            $workerId,
        )->get();
    }

    public function record(
        int $workerId,
        int $startedAt,
        int $earlyEnds,
    ): void {
        $this->slotOf(
            $this->startedAt,
            $workerId,
        )->set($startedAt);
        $this->slotOf(
            $this->earlyEnds,
            $workerId,
        )->set($earlyEnds);
    }

    /**
     * @param array<int, Long> $slots
     */
    private function slotOf(
        array $slots,
        int $workerId,
    ): Long {
        return $slots[$workerId] ?? throw new RuntimeException(sprintf(
            'No entry was allocated for worker %d.',
            $workerId,
        ));
    }
}
