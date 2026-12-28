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

namespace FreeDSx\Ldap\Server\System\Resources;

use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\EpochMicroseconds;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;

use function abs;
use function intdiv;
use function max;
use function min;

use const PHP_INT_MAX;

/**
 * The memory that new tasks must leave for the running ones, or PHP may end the process.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SpareMemory
{
    /**
     * What the system must still give the process, in bytes (16 MiB).
     */
    private const AVAILABLE = 16_777_216;

    /**
     * What must be left of the memory limit, in bytes (8 MiB).
     */
    private const UNUSED = 8_388_608;

    /**
     * One part in this many must be left on top, for the idle clients to become busy.
     */
    private const BUSY_SHARE = 4;

    /**
     * What the stacks started after one check may take together, in bytes (4 MiB).
     */
    private const UNCHECKED = 4_194_304;

    /**
     * The microseconds after which the running tasks may have used up what a check found.
     */
    private const CHECK_LIFETIME = 10_000;

    private int $divisor = 1;

    private int $tasksPerCheck;

    private int $tasksLeft = 0;

    private int $checkedAt = 0;

    /**
     * @param int $stackSize the bytes each task takes for its stack, 2 MiB unless PHP is told otherwise.
     */
    public function __construct(
        private readonly SystemResources $resources = new SystemResources(),
        int $stackSize = 2_097_152,
        private readonly ClockInterface $clock = new SystemClock(),
    ) {
        $this->tasksPerCheck = max(
            1,
            intdiv(
                self::UNCHECKED,
                $stackSize,
            ),
        );
    }

    /**
     * Counts one more task, unless too little memory would be left.
     */
    public function hasRoomForTask(): bool
    {
        $this->checkOnceNeeded();
        if ($this->tasksLeft === 0) {
            return false;
        }
        $this->tasksLeft--;

        return true;
    }

    /**
     * Asks tasks to leave only half from now on, for those that end the server.
     */
    public function useReserve(): void
    {
        $this->divisor = 2;
        $this->tasksPerCheck = 1;
        $this->tasksLeft = 0;
    }

    private function checkOnceNeeded(): void
    {
        $now = EpochMicroseconds::fromDateTime($this->clock->now());

        // A clock set back must not keep a check for longer.
        if ($this->tasksLeft > 0 && abs($now - $this->checkedAt) < self::CHECK_LIFETIME) {
            return;
        }

        $this->checkedAt = $now;
        $this->tasksLeft = $this->isEnoughLeft()
            ? $this->tasksPerCheck
            : 0;
    }

    private function isEnoughLeft(): bool
    {
        return $this->resources->hasUnusedMemory($this->needed($this->unused()))
            && $this->resources->canAllocate($this->needed(self::AVAILABLE));
    }

    private function unused(): int
    {
        $headroom = $this->resources->memoryHeadroom() ?? PHP_INT_MAX;
        $busy = intdiv(
            $headroom,
            self::BUSY_SHARE,
        );

        // A server that starts with little memory must still serve clients.
        return min(
            self::UNUSED + $busy,
            intdiv(
                $headroom,
                2,
            ),
        );
    }

    private function needed(int $bytes): int
    {
        return intdiv(
            $bytes,
            $this->divisor,
        );
    }
}
