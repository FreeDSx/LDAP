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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ReloadNotAdoptedReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionAcceptor;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\ServerSignalsInterface;
use FreeDSx\Ldap\Server\ServerRunner\ServerRunnerInterface;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Socket\SocketServerInterface;

/**
 * Serves clients from one process, each in a fiber of its own on an event loop.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerRunner implements ServerRunnerInterface
{
    private bool $isShuttingDown = false;

    /**
     * @param ?BackgroundTasksInterface $backgroundTasks Null for a worker since a pool runs them in a process of their own.
     * @param ?StoredMetricsRecorder $monitorMetrics The recorder cn=monitor reads, or null when it is disabled.
     */
    public function __construct(
        private readonly EventLoopTaskSpawner $tasks,
        private readonly ServerConfigurationInterface $configuration,
        private readonly SocketServerFactory $socketServerFactory,
        private readonly ConnectionAcceptor $acceptor,
        private readonly ?BackgroundTasksInterface $backgroundTasks,
        private readonly ServerSignalsInterface $signals,
        private readonly ReloadRequester $reloads,
        private readonly ?StoredMetricsRecorder $monitorMetrics = null,
    ) {}

    public function run(): void
    {
        $this->monitorMetrics?->beginWorker(0);
        $this->serve($this->socketServerFactory->makeAndBind());
    }

    /**
     * Serves the clients of a bound listener until it is told to stop, or can no longer follow the reloads of others.
     */
    public function serve(SocketServerInterface $listener): void
    {
        try {
            $this->tasks->runLoop(fn() => $this->acceptFrom($listener));
        } finally {
            $this->signals->restore();
        }

        if (!$this->acceptor->isRetired()) {
            $this->configuration->events()->record(ServerEvent::ShutdownCompleted);
        }
    }

    /**
     * Nothing here may wait before the server accepts since a signal has to find it listening.
     */
    private function acceptFrom(SocketServerInterface $listener): void
    {
        // A worker gets its id and any reloaded configuration only after the fork.
        $this->acceptor->useConfiguration($this->configuration->served());

        // A full server may have no memory to start these once it needs them.
        $shutdowns = $this->tasks->spawnWaiting();
        $this->reloads->start($this->reload(...));
        $this->signals->listen(
            fn(array $cause) => $shutdowns->run(fn() => $this->shutdown($cause)),
            $this->reloads->request(...),
        );
        $this->backgroundTasks?->start();
        $this->acceptor->accept($listener);

        // The clients and background tasks would otherwise run on without a listener.
        if (!$this->acceptor->isRetired()) {
            $this->shutdown([EventContext::REASON => 'accept_failed']);
        }
        $shutdowns->stop();
        $this->reloads->stop();
        $this->signals->endWait();
    }

    private function reload(): void
    {
        if ($this->isShuttingDown || $this->acceptor->isRetired()) {
            return;
        }
        $this->configuration->reload();
        // A failed reload may still have adopted a changed schema.
        $this->acceptor->useConfiguration($this->configuration->served());
        if ($this->configuration->isBehind()) {
            $this->retire();
        }
    }

    /**
     * Ends the process instead of serving an older configuration than the other workers do.
     */
    private function retire(): void
    {
        $this->acceptor->retire();
        $this->configuration->events()->record(
            ServerEvent::ReloadNotAdopted,
            [EventContext::REASON => ReloadNotAdoptedReason::AppliedElsewhere->value],
        );
    }

    /**
     * @param array<string, scalar> $cause
     */
    private function shutdown(array $cause): void
    {
        if ($this->isShuttingDown) {
            return;
        }

        $this->isShuttingDown = true;
        $this->configuration->events()->record(
            ServerEvent::ShutdownStarted,
            $cause,
        );
        $this->tasks->useMemoryReserve();
        $this->backgroundTasks?->stop();
        // Waits for the clients itself when there is no memory for a task that does.
        $this->acceptor->shutdown();
    }
}
