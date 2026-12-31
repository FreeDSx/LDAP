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

use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;

use function abs;
use function min;

/**
 * Has a worker with more clients than another leave the next one to it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class WorkerBalance
{
    /**
     * Keeps workers from waiting over counts that short connections change all the time.
     */
    private const TOLERATED_LEAD = 2;

    private const CHECK_SECONDS = 0.0002;

    private const MAX_WAIT_SECONDS = 0.002;

    /**
     * Keeps a clock that was changed during a wait from ending the balance for long.
     */
    private const MAX_OVERRUN_SECONDS = 1.0;

    private float $waitEndedAt = 0.0;

    private float $overrun = 0.0;

    public function __construct(
        private readonly ProcessCounters $counters,
        private readonly SleeperInterface $sleeper,
        private readonly ClockInterface $clock,
        private readonly int $workers,
    ) {}

    /**
     * Waits a moment while this worker is too far ahead, unless its last wait took too long.
     */
    public function awaitTurn(): void
    {
        $startedAt = $this->now();
        if ($this->secondsSince($this->waitEndedAt) < $this->overrun) {
            return;
        }

        while ($this->isAhead()) {
            $waited = $this->secondsSince($startedAt);
            if ($waited >= self::MAX_WAIT_SECONDS) {
                $this->endWait($waited);

                return;
            }
            $this->sleeper->sleep(self::CHECK_SECONDS);
        }
    }

    /**
     * A busy process waits longer than it means to, and clients that arrive together would each wait that long.
     */
    private function endWait(float $waited): void
    {
        $this->waitEndedAt = $this->now();
        $this->overrun = min(
            $waited - self::MAX_WAIT_SECONDS,
            self::MAX_OVERRUN_SECONDS,
        );
    }

    private function isAhead(): bool
    {
        $lead = $this->counters->lead(
            Counter::HeldConnections,
            $this->workers,
        );

        return $lead > self::TOLERATED_LEAD;
    }

    /**
     * Counts a clock that was set back as time that passed.
     */
    private function secondsSince(float $time): float
    {
        return abs($this->now() - $time);
    }

    private function now(): float
    {
        return (float) $this->clock->now()->format('U.u');
    }
}
