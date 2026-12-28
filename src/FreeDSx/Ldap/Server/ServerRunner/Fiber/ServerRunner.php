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
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionAcceptor;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\ServerSignalsInterface;
use FreeDSx\Ldap\Server\ServerRunner\ServerRunnerInterface;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;

/**
 * Serves every client from one process, each in a fiber of its own on an event loop.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ServerRunner implements ServerRunnerInterface
{
    private bool $isShuttingDown = false;

    public function __construct(
        private readonly EventLoopTaskSpawner $tasks,
        private readonly ServerConfiguration $configuration,
        private readonly SocketServerFactory $socketServerFactory,
        private readonly ConnectionAcceptor $acceptor,
        private readonly BackgroundTasksInterface $backgroundTasks,
        private readonly ServerSignalsInterface $signals,
        private readonly ReloadRequester $reloads,
    ) {}

    public function run(): void
    {
        try {
            $this->tasks->runLoop($this->serve(...));
        } finally {
            $this->signals->restore();
        }

        $this->configuration->events()->record(ServerEvent::ShutdownCompleted);
    }

    /**
     * Nothing here may wait before the server accepts since a signal has to find it listening.
     */
    private function serve(): void
    {
        $server = $this->socketServerFactory->makeAndBind();

        // A full server may have no memory to start these once it needs them.
        $shutdowns = $this->tasks->spawnWaiting();
        $this->reloads->start($this->reload(...));
        $this->signals->listen(
            fn(array $cause) => $shutdowns->run(fn() => $this->shutdown($cause)),
            $this->reloads->request(...),
        );
        $this->backgroundTasks->start();
        $this->acceptor->accept($server);

        // The clients and background tasks would otherwise run on without a listener.
        $this->shutdown([EventContext::REASON => 'accept_failed']);
        $shutdowns->stop();
        $this->reloads->stop();
    }

    private function reload(): void
    {
        if ($this->isShuttingDown || !$this->configuration->reload()) {
            return;
        }

        $this->acceptor->useConfiguration($this->configuration->served());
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
        $this->backgroundTasks->stop();
        // Waits for the clients itself when there is no memory for a task that does.
        $this->acceptor->shutdown();
    }
}
