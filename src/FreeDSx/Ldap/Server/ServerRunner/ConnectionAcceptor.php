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

namespace FreeDSx\Ldap\Server\ServerRunner;

use Closure;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskNotStartedException;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskSpawnerInterface;
use FreeDSx\Socket\Exception\AcceptException;
use FreeDSx\Socket\SocketInterface;
use FreeDSx\Socket\SocketServerInterface;
use Throwable;

/**
 * Accepts clients on a bound socket, handling each in its own task, and drains them on shutdown.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ConnectionAcceptor
{
    /**
     * Seconds that let every other task have a turn.
     */
    private const MEMORY_PAUSE = 0.001;

    private SocketServerInterface $server;

    private bool $isShuttingDown = false;

    private bool $isRetired = false;

    /**
     * Active client sockets keyed by spl_object_id, to force-close what lingers past the drain timeout.
     *
     * @var array<int, SocketInterface>
     */
    private array $activeSockets = [];

    /**
     * Active protocol handlers keyed by spl_object_id of their socket, to send each a Notice of Disconnect.
     *
     * @var array<int, ServerProtocolHandler>
     */
    private array $activeHandlers = [];

    private readonly AcceptBackoff $acceptBackoff;

    /**
     * @param bool $isTlsHandshakeDeferred Whether each connection negotiates TLS itself rather than the listener.
     * @param StoppableSleeperInterface $sleeper Stopped once the last client of a drain has closed.
     * @param ?BackgroundTasksInterface $backgroundTasks Ticked between accepts; null when this process runs none.
     */
    public function __construct(
        private ServedConfiguration $configuration,
        private readonly bool $isTlsHandshakeDeferred,
        private readonly ConnectionSlotsInterface $connectionSlots,
        private readonly TaskSpawnerInterface $spawner,
        private readonly StoppableSleeperInterface $sleeper,
        private readonly MetricsRecorderInterface $metricsRecorder = new NullMetricsRecorder(),
        private readonly ?BackgroundTasksInterface $backgroundTasks = null,
    ) {
        $this->acceptBackoff = new AcceptBackoff();
    }

    /**
     * Accepts clients on the bound socket until a shutdown is requested.
     */
    public function accept(SocketServerInterface $server): void
    {
        $this->server = $server;
        $this->configuration->record(ServerEvent::ServerStarted);
        $this->metricsRecorder->record(new ServerObservation(
            ServerTransition::Started,
            time(),
        ));
        $this->configuration->notifyReady();

        do {
            $this->backgroundTasks?->tick();

            try {
                $socket = $this->server->accept($this->configuration->acceptTimeout());
            } catch (AcceptException $e) {
                // Sleeping lets the connection tasks run and release descriptors.
                $this->sleeper->sleep($this->acceptBackoff->failed(
                    $e,
                    $this->configuration->events(),
                ));

                continue;
            } catch (Throwable $e) {
                $this->configuration->record(
                    ServerEvent::ServerAcceptFailed,
                    cause: $e,
                );

                break;
            }

            if ($socket === null) {
                continue;
            }
            $this->acceptBackoff->accepted($this->configuration->events());

            // A shutdown that began while accepting may already be draining
            if ($this->isShuttingDown) {
                $this->configuration->record(
                    ServerEvent::ClientRejected,
                    [EventContext::REASON => 'shutting_down'] + ConnectionContext::forSocket($socket)->toLogContext(),
                );
                $socket->close();

                break;
            }

            if (!$this->acquireConnectionSlot($socket)) {
                $this->metricsRecorder->record(ConnectionObservation::Rejected);
                $socket->close();

                continue;
            }

            $this->handleInTask($socket);
        } while (!$this->isShuttingDown);

        if (!$this->isRetired) {
            $this->configuration->record(ServerEvent::ShutdownDraining);
        }
    }

    /**
     * Stops accepting, tells connected clients the server is going away, and drains what is still in flight.
     */
    public function shutdown(): void
    {
        if ($this->isShuttingDown) {
            return;
        }

        $this->stop(static function (ServerProtocolHandler $handler): void {
            $handler->shutdown();
        });
    }

    /**
     * Whether accepting stopped because the worker fell behind a reload, rather than for a shutdown.
     */
    public function isRetired(): bool
    {
        return $this->isRetired;
    }

    /**
     * Stops accepting for a worker left on an older configuration, ending each session as unavailable to reconnect.
     */
    public function retire(): void
    {
        if ($this->isShuttingDown) {
            return;
        }

        $this->isRetired = true;
        $this->stop(self::endAsUnavailable(...));
    }

    /**
     * Adopts a reloaded configuration for new connections, and for the open ones when its schema differs.
     */
    public function useConfiguration(ServedConfiguration $configuration): void
    {
        $previous = $this->configuration;
        $this->configuration = $configuration;

        if ($this->isShuttingDown || $configuration->hasSameSchema($previous)) {
            return;
        }

        $notSwitched = [];
        foreach ($this->activeHandlers as $socketId => $handler) {
            if (!$configuration->switchSession($handler)) {
                $notSwitched[$socketId] = $handler;
            }
        }

        $this->endSessions(
            self::endAsUnavailable(...),
            $notSwitched,
        );
    }

    private static function endAsUnavailable(ServerProtocolHandler $handler): void
    {
        $handler->endAsUnavailable();
    }

    private function acquireConnectionSlot(SocketInterface $socket): bool
    {
        $ofProcess = $this->configuration->maxConnectionsOfProcess();
        if ($ofProcess > 0 && count($this->activeSockets) >= $ofProcess) {
            $this->recordConnectionLimit(
                $socket,
                $ofProcess,
            );

            return false;
        }

        $ofServer = $this->configuration->maxConnections();
        if ($this->connectionSlots->tryAcquire($ofServer)) {
            return true;
        }
        $this->recordConnectionLimit(
            $socket,
            $ofServer,
        );

        return false;
    }

    private function recordConnectionLimit(
        SocketInterface $socket,
        int $maxConnections,
    ): void {
        $this->configuration->record(
            ServerEvent::ClientRejected,
            [
                EventContext::REASON => 'connection_limit',
                'max_connections' => $maxConnections,
            ] + ConnectionContext::forSocket($socket)->toLogContext(),
        );
    }

    private function handleInTask(SocketInterface $socket): void
    {
        $socketId = spl_object_id($socket);
        // A task may start only later, and a shutdown before then still has to close its socket.
        $this->activeSockets[$socketId] = $socket;

        try {
            $this->spawner->spawn(function () use ($socket, $socketId): void {
                try {
                    $this->metricsRecorder->record(ConnectionObservation::Opened);
                    $this->handleClient($socket, $socketId);
                } finally {
                    unset($this->activeSockets[$socketId]);
                    unset($this->activeHandlers[$socketId]);

                    $this->connectionSlots->release();
                    $this->endDrainOnceEmpty();
                    $this->metricsRecorder->record(ConnectionObservation::Closed);
                }
            });
        } catch (TaskNotStartedException $e) {
            $this->refuseUnstartedClient(
                $socket,
                $e,
            );
        }
    }

    private function refuseUnstartedClient(
        SocketInterface $socket,
        TaskNotStartedException $failure,
    ): void {
        unset($this->activeSockets[spl_object_id($socket)]);
        $this->connectionSlots->release();
        $this->metricsRecorder->record(ConnectionObservation::Rejected);
        $this->configuration->record(
            ServerEvent::ClientRejected,
            [EventContext::REASON => 'not_started'] + ConnectionContext::forSocket($socket)->toLogContext(),
            cause: $failure,
        );
        $socket->close();
    }

    private function handleClient(
        SocketInterface $socket,
        int $socketId,
    ): void {
        $connection = ConnectionContext::forSocket(
            $socket,
            connId: $socketId,
        );
        $context = $connection->toLogContext();
        $this->configuration->record(
            ServerEvent::ClientConnected,
            $context,
        );

        try {
            if (!$this->encryptConnectionIfDeferred($socket, $context)) {
                return;
            }
            // A session that starts once a shutdown has begun would never be told to end.
            if ($this->isShuttingDown) {
                return;
            }

            $handler = $this->makeHandler(
                $socket,
                $connection,
            );
            $this->activeHandlers[$socketId] = $handler;
            $closeReason = $handler->handle();

            if ($closeReason !== null) {
                $this->metricsRecorder->record($closeReason);
            }
        } catch (Throwable $e) {
            $this->configuration->record(
                ServerEvent::ClientError,
                $context,
                cause: $e,
            );
        } finally {
            $this->configuration->record(
                ServerEvent::ClientClosed,
                $context,
            );
            $socket->close();
        }
    }

    private function makeHandler(
        SocketInterface $socket,
        ConnectionContext $connection,
    ): ServerProtocolHandler {
        $configuration = $this->configuration;
        $handler = $configuration->makeHandler(
            $socket,
            $connection,
        );

        // The schema may change while the handler is built.
        if (!$configuration->hasSameSchema($this->configuration)) {
            $this->configuration->switchSession($handler);
        }

        return $handler;
    }

    /**
     * Runs in the connection's own task, so a slow or silent handshake never holds up the accept loop.
     *
     * @param array<string, int|string> $context
     */
    private function encryptConnectionIfDeferred(
        SocketInterface $socket,
        array $context,
    ): bool {
        if (!$this->isTlsHandshakeDeferred) {
            return true;
        }

        try {
            $socket->encrypt(true);
        } catch (Throwable $e) {
            $this->configuration->record(
                ServerEvent::ClientTlsFailed,
                $context,
                cause: $e,
            );

            return false;
        }

        return true;
    }

    /**
     * @param Closure(ServerProtocolHandler): void $endSession
     */
    private function stop(Closure $endSession): void
    {
        $this->isShuttingDown = true;
        $this->server->close();
        // Every session is told first since a timeout of zero closes the connections at once.
        $this->endSessions(
            $endSession,
            $this->activeHandlers,
        );
        // A client that stopped reading holds up its own session's end, never the drain timer or the other sessions.
        $this->startDrainTimeout();
    }

    /**
     * @param Closure(ServerProtocolHandler): void $endSession
     * @param array<int, ServerProtocolHandler> $handlers
     */
    private function endSessions(
        Closure $endSession,
        array $handlers,
    ): void {
        foreach ($handlers as $socketId => $handler) {
            // A session may end while the ones before it wait for memory.
            if (($this->activeHandlers[$socketId] ?? null) !== $handler) {
                continue;
            }

            try {
                $this->spawnOnceMemoryIsFree(fn() => $this->endSession(
                    $handler,
                    $endSession,
                ));
            } catch (TaskNotStartedException $e) {
                $this->recordNotifyFailed($e);
                $this->closeIfStillServed(
                    $socketId,
                    $handler,
                );
            }
        }
    }

    /**
     * A new connection may have taken the id of one that ended.
     */
    private function closeIfStillServed(
        int $socketId,
        ServerProtocolHandler $handler,
    ): void {
        if (($this->activeHandlers[$socketId] ?? null) === $handler) {
            ($this->activeSockets[$socketId] ?? null)?->close();
        }
    }

    /**
     * @param Closure(ServerProtocolHandler): void $endSession
     */
    private function endSession(
        ServerProtocolHandler $handler,
        Closure $endSession,
    ): void {
        try {
            $endSession($handler);
        } catch (Throwable $e) {
            $this->recordNotifyFailed($e);
        }
    }

    private function recordNotifyFailed(Throwable $cause): void
    {
        $this->configuration->record(
            ServerEvent::ClientNotifyFailed,
            cause: $cause,
        );
    }

    private function startDrainTimeout(): void
    {
        try {
            $this->spawnOnceMemoryIsFree($this->drain(...));
        } catch (TaskNotStartedException) {
            $this->drain();
        }
    }

    /**
     * @param Closure(): void $task
     * @throws TaskNotStartedException when there is no memory for it even then.
     */
    private function spawnOnceMemoryIsFree(Closure $task): void
    {
        try {
            $this->spawner->spawn($task);

            return;
        } catch (TaskNotStartedException) {
            // The tasks started so far end meanwhile and give their memory back.
            $this->sleeper->sleep(self::MEMORY_PAUSE);
        }

        $this->spawner->spawn($task);
    }

    private function drain(): void
    {
        if ($this->activeSockets === []) {
            return;
        }

        $this->sleeper->sleep($this->configuration->shutdownTimeout());
        $this->closeLingering();
    }

    private function closeLingering(): void
    {
        if ($this->activeSockets === []) {
            return;
        }

        // A retire is no shutdown, and the event that retired the worker already reports its sessions ending.
        if (!$this->isRetired) {
            $this->configuration->record(
                ServerEvent::ShutdownForced,
                ['active_connections' => count($this->activeSockets)],
            );
        }
        foreach ($this->activeSockets as $socketId => $socket) {
            $socket->close();
            // Its request may be waiting on something other than the client.
            ($this->activeHandlers[$socketId] ?? null)?->abort();
        }
    }

    private function endDrainOnceEmpty(): void
    {
        if ($this->isShuttingDown && $this->activeSockets === []) {
            $this->sleeper->stop();
        }
    }
}
