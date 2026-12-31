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

use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;
use FreeDSx\Socket\SocketServerInterface;

/**
 * One place in a pool that another process takes each time the last one has ended.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ProcessSlot
{
    private ?ChildProcess $child = null;

    private float $startedAt = 0.0;

    private float $dueAt = 0.0;

    private bool $wasLost = false;

    public function __construct(
        public readonly int $id,
        private readonly PooledProcessInterface $process,
        private readonly RestartTracker $restarts,
    ) {}

    public function name(): string
    {
        return $this->process->name($this->id);
    }

    /**
     * Runs its process, within the fork made for it.
     */
    public function run(SocketServerInterface $listener): void
    {
        $this->process->run(
            $this->id,
            $listener,
            $this->wasLost,
        );
    }

    /**
     * The process running in it, or null while there is none.
     */
    public function child(): ?ChildProcess
    {
        return $this->child;
    }

    public function isDue(float $now): bool
    {
        return $this->child === null && $now >= $this->dueAt;
    }

    /**
     * Drops what is left of a wait before the next process.
     */
    public function skipDelay(): void
    {
        $this->dueAt = 0.0;
    }

    public function started(
        ChildProcess $child,
        float $now,
    ): void {
        $this->child = $child;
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
     * @param bool $wasLost Whether the process ended without being told to.
     */
    public function ended(
        float $now,
        bool $wasLost,
    ): void {
        $this->child = null;
        $this->wasLost = $wasLost;
        $this->dueAt = $now + $this->restarts->ended((int) (($now - $this->startedAt) * 1000));
    }

    public function restarts(): RestartTracker
    {
        return $this->restarts;
    }
}
