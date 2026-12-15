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

namespace FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl;

use Closure;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;

use function posix_getpid;

/**
 * Runs periodic and long-lived background tasks as forked child processes under PCNTL.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PcntlBackgroundTasks implements BackgroundTasksInterface
{
    /**
     * Only the owner PID may interact with the tasks it created.
     */
    private readonly int $ownerPid;

    public function __construct(
        private readonly TaskProcesses $processes,
        private readonly PeriodicTaskRunner $periodicTasks,
        private readonly LongLivedTaskRunner $longLivedTasks,
    ) {
        $this->ownerPid = posix_getpid();
    }

    public function onChildStart(Closure $onStart): void
    {
        $this->processes->onChildStart($onStart);
    }

    public function hasTasks(): bool
    {
        return $this->longLivedTasks->hasTasks() || $this->periodicTasks->hasTasks();
    }

    public function recordLostProcess(): void
    {
        // The parent sees each task's process end as it reaps it, and a lost parent takes the server with it.
    }

    public function start(): void
    {
        if (!$this->ownsTasks()) {
            return;
        }

        $this->longLivedTasks->start();
    }

    public function tick(): void
    {
        if (!$this->ownsTasks()) {
            return;
        }

        $this->longLivedTasks->tick();
        $this->periodicTasks->tick();
    }

    public function stop(): void
    {
        if (!$this->ownsTasks()) {
            return;
        }

        $this->processes->end([
            ...$this->longLivedTasks->stop(),
            ...$this->periodicTasks->takeChildren(),
        ]);
    }

    public function releaseInherited(): void
    {
        $this->longLivedTasks->releaseInherited();
        $this->periodicTasks->releaseInherited();
    }

    private function ownsTasks(): bool
    {
        return posix_getpid() === $this->ownerPid;
    }
}
