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

use Closure;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ReloadNotAdoptedReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\CoroutineStoppableSleeper;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\CoroutineTaskSpawner;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionAcceptor;
use FreeDSx\Ldap\Server\ServerRunner\ServedConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\NoWorkerStartRecorder;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart\NoRestartBackoff;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart\RestartBackoffInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\WorkerStartRecorderInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\ConnectionSlots;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerConfiguration;
use FreeDSx\Ldap\Server\SocketServerFactory;
use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Swoole\Process;
use Throwable;

use const SIGHUP;
use const SWOOLE_CHANNEL_CLOSED;

/**
 * One coroutine process serving its own listening socket.
 *
 * A single-process runner is one of these and a pooled runner is several (each in its own worker process).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class Worker
{
    /**
     * A bounded wait keeps a timer pending, so Swoole never mistakes a waiting worker for a deadlock.
     */
    private const POLL_SECONDS = 1.0;

    /**
     * How long a worker waits before reading for a new round, so signals sent to the whole pool all join it.
     */
    private const SETTLE_SECONDS = 0.1;

    /**
     * The reason a worker starts shutting down unsignalled, having started after the pool began stopping.
     */
    private const POOL_STOPPING = 'pool_stopping';

    private ?ConnectionAcceptor $acceptor = null;

    private bool $isShuttingDown = false;

    private bool $hasStartedBackgroundTasks = false;

    /**
     * Wakes the coroutine that follows reload rounds.
     *
     * @var ?Channel<bool>
     */
    private ?Channel $reloadWakeup = null;

    /**
     * Wakes a worker waiting until it may serve again.
     *
     * @var ?Channel<bool>
     */
    private ?Channel $servable = null;

    /**
     * @param ?BackgroundTasksInterface $backgroundTasks Null for a worker that does not run them, since they must run once.
     * @param int $workerId The pool's id for this worker. 0 for a single process.
     * @param ?StoredMetricsRecorder $monitorMetrics The recorder cn=monitor reads, or null when it is disabled.
     */
    public function __construct(
        private readonly WorkerConfiguration $configuration,
        private readonly SocketServerFactory $socketServerFactory,
        private readonly ConnectionSlots $connectionSlots,
        private readonly WorkerStartRecorderInterface $startRecorder = new NoWorkerStartRecorder(),
        private readonly RestartBackoffInterface $restartBackoff = new NoRestartBackoff(),
        private readonly MetricsRecorderInterface $metricsRecorder = new NullMetricsRecorder(),
        private readonly ?BackgroundTasksInterface $backgroundTasks = null,
        private readonly int $workerId = 0,
        private readonly ?StoredMetricsRecorder $monitorMetrics = null,
    ) {}

    /**
     * Serves connections until a shutdown signal, then drains what is still in flight.
     */
    public function run(): void
    {
        $context = ['worker_id' => $this->workerId];

        CoroutineHooks::enable();
        $this->claimWorkerMetrics();
        $this->connectionSlots->claimWorker($this->workerId);

        Coroutine\run(function () use ($context): void {
            $this->reloadWakeup = new Channel(1);
            $this->servable = new Channel(1);
            // Registered before the start is recorded, since the master signals only workers that recorded one.
            $this->registerShutdownSignals($context);
            $this->start($context);
            Coroutine::create(fn() => $this->followReloads($context));

            $isServable = true;
            while ($isServable && $this->awaitServable()) {
                $isServable = $this->serve();
            }
            // Ends the reload follower once the worker serves no longer, or the coroutine scope never closes.
            $this->reloadWakeup?->close();
        });

        $this->events()->record(ServerEvent::ShutdownCompleted);
    }

    /**
     * Records the start for a pool's master, waits out any restart delay, then adopts the newest reload round.
     *
     * @param array<string, scalar> $context
     */
    private function start(array $context): void
    {
        if (!$this->startRecorder->recordStart($this->workerId)) {
            $this->beginShutdown([EventContext::REASON => self::POOL_STOPPING]);

            return;
        }
        // Waited once the master can signal this worker, for a stop during the wait to shut it down cleanly.
        $this->restartBackoff->awaitStart($this->workerId);
        if ($this->isShuttingDown) {
            return;
        }

        // Adopting a round may read the directory's settings, and storage is reachable only within a coroutine.
        $this->inOwnCoroutine(function () use ($context): void {
            $this->configuration->adoptOnStart($context);
        });
    }

    /**
     * Nothing yields between publishing the acceptor and accepting, so a shutdown signal always finds it listening.
     *
     * @return bool whether the worker may serve again, which only an acceptor retired for falling behind allows
     */
    private function serve(): bool
    {
        if ($this->isShuttingDown) {
            return false;
        }

        $acceptor = new ConnectionAcceptor(
            $this->servedConfiguration(),
            $this->socketServerFactory->isTlsHandshakeDeferred(),
            $this->connectionSlots,
            new CoroutineTaskSpawner(),
            new CoroutineStoppableSleeper(),
            $this->metricsRecorder,
            $this->backgroundTasks,
        );

        // The socket must be bound inside the coroutine for Swoole to hook stream_socket_accept() as yielding.
        $server = $this->socketServerFactory->makeAndBind();
        $this->startBackgroundTasks();
        $this->acceptor = $acceptor;
        $acceptor->accept($server);

        return $acceptor->isRetired();
    }

    /**
     * Waits unbound until this worker has adopted the newest reload another applied, so the pool sends it no connections.
     */
    private function awaitServable(): bool
    {
        while (!$this->isShuttingDown && !$this->configuration->isCurrent()) {
            // The tasks never reload, so a waiting worker runs what it would run while serving.
            $this->startBackgroundTasks();
            $this->servable?->pop(self::POLL_SECONDS);
        }

        return !$this->isShuttingDown;
    }

    /**
     * Applies each reload round the pool asks for, whichever worker received the signal that opened it.
     *
     * @param array<string, scalar> $context
     */
    private function followReloads(array $context): void
    {
        while ($this->reloadWakeup !== null) {
            $this->reloadWakeup->pop(self::POLL_SECONDS);
            if ($this->reloadWakeup->errCode === SWOOLE_CHANNEL_CLOSED) {
                return;
            }
            if ($this->configuration->hasRoundToFollow()) {
                Coroutine::sleep(self::SETTLE_SECONDS);
            }
            if ($this->isShuttingDown) {
                return;
            }

            $this->inOwnCoroutine(function () use ($context): void {
                $this->followReload($context + ['signal' => SIGHUP]);
            });
        }
    }

    /**
     * Waits on the work in a coroutine of its own, since a storage connection is released only when its coroutine ends.
     *
     * @param Closure(): void $work
     */
    private function inOwnCoroutine(Closure $work): void
    {
        $done = new Channel(1);
        Coroutine::create(static function () use ($work, $done): void {
            try {
                $work();
                $done->push(true);
            } catch (Throwable $e) {
                $done->push($e);
            }
        });
        $outcome = $done->pop();

        if ($outcome instanceof Throwable) {
            throw $outcome;
        }
    }

    /**
     * @param array<string, scalar> $context
     */
    private function followReload(array $context): void
    {
        $isAdopted = $this->configuration->catchUp($context);
        // A failed reload may still have adopted a changed schema.
        $this->acceptor?->useConfiguration($this->servedConfiguration());

        if ($isAdopted) {
            $this->metricsRecorder->record(new ServerObservation(
                ServerTransition::Reloaded,
                time(),
            ));
            $this->wake($this->servable);
        }

        $acceptor = $this->acceptor;
        if ($acceptor === null || !$this->configuration->isBehind()) {
            return;
        }

        $this->acceptor = null;
        $acceptor->retire();
        $this->events()->record(
            ServerEvent::ReloadNotAdopted,
            $context + [EventContext::REASON => ReloadNotAdoptedReason::AppliedElsewhere->value],
        );
    }

    private function servedConfiguration(): ServedConfiguration
    {
        return new ServedConfiguration(
            $this->configuration->options(),
            $this->configuration->protocolFactory(),
            $this->events(),
        );
    }

    private function startBackgroundTasks(): void
    {
        if ($this->hasStartedBackgroundTasks) {
            return;
        }

        $this->hasStartedBackgroundTasks = true;
        $this->backgroundTasks?->start();
    }

    /**
     * @param ?Channel<bool> $channel
     */
    private function wake(?Channel $channel): void
    {
        if ($channel !== null && $channel->isEmpty()) {
            $channel->push(true);
        }
    }

    /**
     * A worker the pool restarts reuses its id, so claiming it here discards what its predecessor left behind.
     */
    private function claimWorkerMetrics(): void
    {
        $this->monitorMetrics?->beginWorker($this->workerId);
    }

    private function events(): EventLogger
    {
        return $this->configuration->events()->withContext(['worker_id' => $this->workerId]);
    }

    /**
     * @param array<string, scalar> $context
     */
    private function registerShutdownSignals(array $context): void
    {
        Process::signal(
            SIGTERM,
            fn(int $signal): null => $this->handleShutdownSignal($signal, $context),
        );
        Process::signal(
            SIGINT,
            fn(int $signal): null => $this->handleShutdownSignal($signal, $context),
        );
        Process::signal(
            SIGQUIT,
            fn(int $signal): null => $this->handleShutdownSignal($signal, $context),
        );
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

    /**
     * Opens a reload round every worker in the pool follows, so a signal to any one of them reloads them all.
     */
    private function handleReloadSignal(): null
    {
        $this->configuration->requestReload();

        // Pushing needs a coroutine, and a pool worker runs this callback without one.
        Coroutine::create(function (): void {
            $this->wake($this->reloadWakeup);
        });

        return null;
    }

    /**
     * @param array<string, scalar> $context
     */
    private function handleShutdownSignal(
        int $signal,
        array $context,
    ): null {
        $this->beginShutdown(['signal' => $signal]);

        return null;
    }

    /**
     * Stops accepting and winds the worker down, recording what started the shutdown.
     *
     * @param array<string, scalar> $cause
     */
    private function beginShutdown(array $cause): void
    {
        if ($this->isShuttingDown) {
            return;
        }

        $this->isShuttingDown = true;
        // Closing wakes both waits from any context, where a push outside a coroutine is a fatal error.
        $this->reloadWakeup?->close();
        $this->servable?->close();
        $this->restartBackoff->stop();
        $this->events()->record(
            ServerEvent::ShutdownStarted,
            $cause,
        );

        // Task stops and client notices need a coroutine for hooked I/O; a pool worker runs this callback without one.
        Coroutine::create(function (): void {
            $this->backgroundTasks?->stop();
        });
        Coroutine::create(function (): void {
            $this->acceptor?->shutdown();
        });
    }
}
