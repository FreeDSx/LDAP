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

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessCounters;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessMetrics;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\ServerSignalsInterface;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\WaitingTask;
use FreeDSx\Socket\SocketServerInterface;

/**
 * Runs the background tasks of a pool apart from the workers that serve clients.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class TaskProcess implements PooledProcessInterface
{
    /**
     * @param ?ProcessMetrics $metrics What cn=monitor reads of the processes, or null when it is disabled.
     */
    public function __construct(
        private ProcessCounters $counters,
        private EventLoopTaskSpawner $tasks,
        private BackgroundTasksInterface $backgroundTasks,
        private ServerSignalsInterface $signals,
        private ?ProcessMetrics $metrics,
    ) {}

    public function name(int $id): string
    {
        return 'background tasks';
    }

    public function run(
        int $id,
        SocketServerInterface $listener,
        bool $replacesLost,
    ): void {
        $listener->close(shutdown: false);
        $this->counters->claim($id);
        $this->metrics?->beginTaskProcess($id);

        if ($replacesLost) {
            $this->backgroundTasks->recordLostProcess();
        }
        $this->tasks->runLoop($this->runTasks(...));
    }

    private function runTasks(): void
    {
        $shutdown = $this->tasks->spawnWaiting();
        $this->signals->listen(
            fn() => $shutdown->run(fn() => $this->stop($shutdown)),
            // The tasks keep the configuration they started with.
            static fn(): null => null,
        );
        $this->backgroundTasks->start();
    }

    private function stop(WaitingTask $shutdown): void
    {
        $this->tasks->useMemoryReserve();
        $this->backgroundTasks->stop();
        $shutdown->stop();
    }
}
