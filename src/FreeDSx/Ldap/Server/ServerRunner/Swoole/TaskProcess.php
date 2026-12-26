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

use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart\RestartBackoffInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\WorkerStartRecorderInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\ReloadState;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Process;

use function cli_set_process_title;

use const SIGHUP;
use const SIGINT;
use const SIGQUIT;
use const SIGTERM;
use const SIGUSR1;
use const SIGUSR2;

/**
 * The pool process that runs the server's background tasks, apart from the workers serving clients.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class TaskProcess
{
    public const TITLE = 'freedsx: background tasks';

    /**
     * A bounded wait keeps a timer pending, so Swoole never mistakes an idle process for a deadlock.
     */
    private const POLL_SECONDS = 1.0;

    private bool $isStopping = false;

    /**
     * Wakes the process once it is stopping.
     *
     * @var ?Channel<bool>
     */
    private ?Channel $stopped = null;

    /**
     * @param int $processId The pool's id for this process, after those of the serving workers.
     * @param ?StoredMetricsRecorder $monitorMetrics The recorder cn=monitor reads, or null when it is disabled.
     */
    public function __construct(
        private readonly BackgroundTasksInterface $backgroundTasks,
        private readonly ReloadState $reloadState,
        private readonly int $processId,
        private readonly WorkerStartRecorderInterface $startRecorder,
        private readonly RestartBackoffInterface $restartBackoff,
        private readonly ?StoredMetricsRecorder $monitorMetrics = null,
    ) {}

    /**
     * Runs the tasks until a shutdown signal, then waits for them to stop.
     */
    public function run(): void
    {
        @cli_set_process_title(self::TITLE);
        CoroutineHooks::enable();
        $this->monitorMetrics?->beginTaskProcess($this->processId);

        Coroutine\run(function (): void {
            $this->stopped = new Channel(1);
            // Registered before the start is recorded, since the master signals only processes that recorded one.
            $this->registerSignals();
            $this->start();
            while (!$this->isStopping) {
                $this->stopped?->pop(self::POLL_SECONDS);
            }
        });
    }

    private function start(): void
    {
        $replacesLostProcess = $this->startRecorder->previousWasLost($this->processId);

        if (!$this->startRecorder->recordStart($this->processId)) {
            $this->stop();

            return;
        }
        // A process that died ended its tasks with it, which shows them failed through the restart wait.
        if ($replacesLostProcess) {
            $this->backgroundTasks->recordLostProcess();
        }

        // Waited once the master can signal this process, for a stop during the wait to end it cleanly.
        $this->restartBackoff->awaitStart($this->processId);

        if ($this->isStopping) {
            return;
        }

        $this->backgroundTasks->start();
    }

    private function stop(): void
    {
        if ($this->isStopping) {
            return;
        }

        $this->isStopping = true;
        $this->restartBackoff->stop();
        // Closing wakes the wait from any context, where a push outside a coroutine is a fatal error.
        $this->stopped?->close();
        // Task stops need a coroutine for hooked I/O; a pool process runs signal callbacks without one.
        Coroutine::create(function (): void {
            $this->backgroundTasks->stop();
        });
    }

    private function registerSignals(): void
    {
        foreach ([SIGTERM, SIGINT, SIGQUIT] as $signal) {
            Process::signal(
                $signal,
                fn(): null => $this->handleShutdownSignal(),
            );
        }
        Process::signal(
            SIGHUP,
            fn(): null => $this->handleReloadSignal(),
        );
        // Unused here, and their default action would end the process.
        foreach ([SIGUSR1, SIGUSR2] as $signal) {
            Process::signal(
                $signal,
                static fn(): null => null,
            );
        }
    }

    private function handleShutdownSignal(): null
    {
        $this->stop();

        return null;
    }

    /**
     * Opens a reload round the serving workers follow, as the replica's sync of the shared configuration asks for.
     */
    private function handleReloadSignal(): null
    {
        $this->reloadState->request();

        return null;
    }
}
