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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\ServerRunner\ServerRunnerInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart\RestartBackoffInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\WorkerProcesses;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\ConnectionSlots;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\ReloadState;
use Swoole\Coroutine;
use Swoole\Process;
use Swoole\Process\Pool;

/**
 * Runs the coroutine accept loop in a pool of worker processes.
 *
 * Every connection lands on one worker on macOS, where SO_REUSEPORT does not balance as it does on Linux.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PooledServerRunner implements ServerRunnerInterface
{
    /**
     * Background tasks run in this worker alone.
     */
    private const OWNER_WORKER_ID = 0;

    private readonly ConnectionSlots $connectionSlots;

    private readonly ReloadState $reloadState;

    /**
     * @param ResettableInterface $resettable Dropped in each worker, so none keeps a connection made before the fork.
     */
    public function __construct(
        private readonly WorkerFactory $workerFactory,
        private readonly int $workers,
        private readonly WorkerProcesses $workerProcesses,
        private readonly RestartBackoffInterface $restartBackoff,
        private readonly ResettableInterface $resettable = new NonResettable(),
    ) {
        if ($this->workers < 2) {
            throw new RuntimeException('A worker pool needs more than one worker.');
        }

        $this->connectionSlots = new ConnectionSlots($this->workers);
        $this->reloadState = new ReloadState();
    }

    public function run(): void
    {
        $pool = new Pool($this->workers);

        $pool->on(
            'WorkerStart',
            fn(Pool $pool, int $workerId): null => $this->runWorker($workerId),
        );
        // The pool reaps only one worker and kills it after 3 s, so the master stops them all itself first.
        $pool->on(
            'Shutdown',
            fn(Pool $pool): null => $this->stopWorkers(),
        );

        // The pool reloads on SIGUSR1 and leaves SIGHUP unhandled, which would terminate the master and orphan
        // every worker. Registering here only suppresses that default, since the master never dispatches it.
        $this->suppressReloadSignal();

        $pool->start();
        Coroutine\run(function (): void {
            // A suppressed SIGHUP stays pending on Linux, and this scheduler would deliver it with its default action.
            $this->suppressReloadSignal();
            $this->workerProcesses->reap();
        });
    }

    private function runWorker(int $workerId): null
    {
        $this->resettable->reset();

        try {
            $this->workerFactory
                ->make(
                    $this->connectionSlots,
                    $this->reloadState,
                    $workerId,
                    $workerId === self::OWNER_WORKER_ID,
                    $this->workerProcesses,
                    $this->restartBackoff,
                )
                ->run();
        } finally {
            $this->workerProcesses->finished($workerId);
        }

        return null;
    }

    private function stopWorkers(): null
    {
        $this->workerProcesses->stop();

        return null;
    }

    private function suppressReloadSignal(): void
    {
        Process::signal(
            SIGHUP,
            static fn(): null => null,
        );
    }
}
