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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;

/**
 * One place in a pool that another process takes each time the last one has ended.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ProcessSlot
{
    private ?RunningProcessInterface $process = null;

    private float $startedAt = 0.0;

    private float $dueAt = 0.0;

    private bool $wasLost = false;

    public function __construct(
        public readonly int $id,
        private readonly RestartTracker $restarts,
    ) {}

    /**
     * The process running in it, or null while there is none.
     */
    public function process(): ?RunningProcessInterface
    {
        return $this->process;
    }

    /**
     * Whether its last process ended unexpectedly.
     */
    public function wasLost(): bool
    {
        return $this->wasLost;
    }

    public function isDue(float $now): bool
    {
        return $this->process === null && $now >= $this->dueAt;
    }

    /**
     * Drops what is left of a wait before the next process.
     */
    public function skipDelay(): void
    {
        $this->dueAt = 0.0;
    }

    public function started(
        RunningProcessInterface $process,
        float $now,
    ): void {
        $this->process = $process;
        $this->startedAt = $now;
    }

    /**
     * The next try waits as long as after a process that ended at once.
     */
    public function notStarted(float $now): void
    {
        $this->dueAt = $now + $this->restarts->ended(0);
    }

    /**
     * @param bool $wasLost Whether the process ended unexpectedly.
     */
    public function ended(
        float $now,
        bool $wasLost,
    ): void {
        $this->process = null;
        $this->wasLost = $wasLost;
        $this->dueAt = $now + $this->restarts->ended((int) (($now - $this->startedAt) * 1000));
    }

    public function restarts(): RestartTracker
    {
        return $this->restarts;
    }
}
