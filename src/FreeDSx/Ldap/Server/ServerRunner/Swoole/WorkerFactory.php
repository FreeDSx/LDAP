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

use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\NoWorkerStartRecorder;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart\NoRestartBackoff;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart\RestartBackoffInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\WorkerStartRecorderInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\ConnectionSlots;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\ReloadState;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerConfiguration;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\SocketServerFactory;

/**
 * Builds the coroutine workers a runner serves on, and a pool's task process, after any fork so nothing is inherited.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class WorkerFactory
{
    /**
     * @param RunnerConfiguration $configuration Each worker process changes only its own copy, made by the fork.
     * @param ?StoredMetricsRecorder $monitorMetrics The recorder cn=monitor reads, or null when it is disabled.
     */
    public function __construct(
        private RunnerConfiguration $configuration,
        private SocketServerFactory $socketServerFactory,
        private MetricsRecorderInterface $metricsRecorder = new NullMetricsRecorder(),
        private ?BackgroundTasksInterface $backgroundTasks = null,
        private ?StoredMetricsRecorder $monitorMetrics = null,
    ) {}

    /**
     * @param ConnectionSlots $connectionSlots Shared by every worker of the server.
     * @param ReloadState $reloadState Shared by every worker of the server.
     * @param int $workerId The pool's id for the worker; 0 for a single process.
     * @param bool $withBackgroundTasks Only a single process runs them in its worker; a pool runs them apart.
     * @param WorkerStartRecorderInterface $startRecorder Tells a pool's master when it may stop the worker.
     * @param RestartBackoffInterface $restartBackoff Holds back a pool worker whose predecessors kept ending early.
     */
    public function make(
        ConnectionSlots $connectionSlots,
        ReloadState $reloadState,
        int $workerId = 0,
        bool $withBackgroundTasks = true,
        WorkerStartRecorderInterface $startRecorder = new NoWorkerStartRecorder(),
        RestartBackoffInterface $restartBackoff = new NoRestartBackoff(),
    ): Worker {
        return new Worker(
            new WorkerConfiguration(
                $this->configuration,
                $reloadState,
            ),
            $this->socketServerFactory,
            $connectionSlots,
            $startRecorder,
            $restartBackoff,
            $this->metricsRecorder,
            $withBackgroundTasks
                ? $this->backgroundTasks
                : null,
            $workerId,
            $this->monitorMetrics,
        );
    }

    /**
     * Builds the pool process that runs the background tasks, apart from the workers serving clients.
     *
     * @param ReloadState $reloadState Shared by every worker of the server.
     * @param WorkerStartRecorderInterface $startRecorder Tells the pool's master when it may stop the process.
     * @param RestartBackoffInterface $restartBackoff Holds back a process whose predecessors kept ending early.
     */
    public function makeTaskProcess(
        ReloadState $reloadState,
        int $processId,
        WorkerStartRecorderInterface $startRecorder,
        RestartBackoffInterface $restartBackoff,
    ): TaskProcess {
        return new TaskProcess(
            $this->backgroundTasks ?? throw new RuntimeException('A task process needs background tasks to run.'),
            $reloadState,
            $processId,
            $startRecorder,
            $restartBackoff,
            $this->monitorMetrics,
        );
    }
}
