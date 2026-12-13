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
use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ServerTransition;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\AcceptBackoff;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\ConnectionSlots;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Socket\Exception\AcceptException;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketServer;
use Swoole\Coroutine;
use Swoole\Coroutine\WaitGroup;
use Throwable;

/**
 * Accepts clients on a bound socket, handling each in its own coroutine, and drains them on shutdown.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ConnectionAcceptor
{
    private SocketServer $server;

    private bool $isShuttingDown = false;

    private bool $isRetired = false;

    /**
     * Active client sockets keyed by spl_object_id, to force-close what lingers past the drain timeout.
     *
     * @var array<int, Socket>
     */
    private array $activeSockets = [];

    /**
     * Active protocol handlers keyed by spl_object_id of their socket, to send each a Notice of Disconnect.
     *
     * @var array<int, ServerProtocolHandler>
     */
    private array $activeHandlers = [];

    private readonly WaitGroup $waitGroup;

    private readonly AcceptBackoff $acceptBackoff;

    /**
     * @param bool $isTlsHandshakeDeferred Whether each connection negotiates TLS itself rather than the listener.
     * @param ?BackgroundTasksInterface $backgroundTasks Ticked between accepts; null when this process runs none.
     */
    public function __construct(
        private ServerProtocolFactoryInterface $serverProtocolFactory,
        private ServerListenerOptionsInterface $options,
        private EventLogger $events,
        private readonly bool $isTlsHandshakeDeferred,
        private readonly ConnectionSlots $connectionSlots,
        private readonly MetricsRecorderInterface $metricsRecorder = new NullMetricsRecorder(),
        private readonly ?BackgroundTasksInterface $backgroundTasks = null,
    ) {
        $this->waitGroup = new WaitGroup();
        $this->acceptBackoff = new AcceptBackoff();
    }

    /**
     * Accepts clients on the bound socket until a shutdown is requested.
     */
    public function accept(SocketServer $server): void
    {
        $this->server = $server;
        $this->events->record(ServerEvent::ServerStarted);
        $this->metricsRecorder->record(new ServerObservation(
            ServerTransition::Started,
            time(),
        ));
        $this->options->getOnServerReady()?->__invoke();

        do {
            $this->backgroundTasks?->tick();

            try {
                $socket = $this->server->accept($this->options->getNetworkConfig()->getSocketAcceptTimeout());
            } catch (AcceptException $e) {
                // Sleeping lets the connection coroutines run and release descriptors.
                Coroutine::sleep($this->acceptBackoff->failed(
                    $e,
                    $this->events,
                ));

                continue;
            } catch (Throwable $e) {
                $this->events->record(
                    ServerEvent::ServerAcceptFailed,
                    cause: $e,
                );

                break;
            }

            if ($socket === null) {
                continue;
            }
            $this->acceptBackoff->accepted($this->events);

            // A shutdown that began while accepting may already be draining
            if ($this->isShuttingDown) {
                $this->events->record(
                    ServerEvent::ClientRejected,
                    [EventContext::REASON => 'shutting_down'] + ConnectionContext::forSocket($socket)->toLogContext(),
                );
                $socket->close();

                break;
            }

            if (!$this->acquireConnectionSlot($socket)) {
                $this->metricsRecorder->record(ConnectionObservation::Rejected);
                $this->server->removeClient($socket);
                $socket->close();

                continue;
            }

            $this->handleInCoroutine($socket);
        } while (!$this->isShuttingDown);

        if (!$this->isRetired) {
            $this->events->record(ServerEvent::ShutdownDraining);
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
        $this->stop(static function (ServerProtocolHandler $handler): void {
            $handler->endAsUnavailable();
        });
    }

    /**
     * Adopts a reloaded configuration, which subsequent connections are accepted and handled under.
     */
    public function useConfiguration(
        ServerListenerOptionsInterface $options,
        ServerProtocolFactoryInterface $serverProtocolFactory,
        EventLogger $events,
    ): void {
        $this->options = $options;
        $this->serverProtocolFactory = $serverProtocolFactory;
        $this->events = $events;
    }

    private function acquireConnectionSlot(Socket $socket): bool
    {
        $maxConnections = $this->options->getNetworkConfig()->getMaxConnections();
        if ($this->connectionSlots->tryAcquire($maxConnections)) {
            return true;
        }
        $this->events->record(
            ServerEvent::ClientRejected,
            [
                EventContext::REASON => 'connection_limit',
                'max_connections' => $maxConnections,
            ] + ConnectionContext::forSocket($socket)->toLogContext(),
        );

        return false;
    }

    private function handleInCoroutine(Socket $socket): void
    {
        $this->waitGroup->add();
        Coroutine::create(function () use ($socket): void {
            $socketId = spl_object_id($socket);
            $this->activeSockets[$socketId] = $socket;
            $this->metricsRecorder->record(ConnectionObservation::Opened);

            try {
                $this->handleClient($socket, $socketId);
            } finally {
                $this->server->removeClient($socket);

                unset($this->activeSockets[$socketId]);
                unset($this->activeHandlers[$socketId]);

                $this->connectionSlots->release();
                $this->metricsRecorder->record(ConnectionObservation::Closed);
                $this->waitGroup->done();
            }
        });
    }

    private function handleClient(
        Socket $socket,
        int $socketId,
    ): void {
        $connection = ConnectionContext::forSocket(
            $socket,
            connId: $socketId,
        );
        $context = $connection->toLogContext();
        $this->events->record(
            ServerEvent::ClientConnected,
            $context,
        );

        try {
            if (!$this->encryptConnectionIfDeferred($socket, $context)) {
                return;
            }

            $handler = $this->serverProtocolFactory->make(
                $socket,
                $connection,
            );
            $this->activeHandlers[$socketId] = $handler;
            $closeReason = $handler->handle();

            if ($closeReason !== null) {
                $this->metricsRecorder->record($closeReason);
            }
        } catch (Throwable $e) {
            $this->events->record(
                ServerEvent::ClientError,
                $context,
                cause: $e,
            );
        } finally {
            $this->events->record(
                ServerEvent::ClientClosed,
                $context,
            );
            $socket->close();
        }
    }

    /**
     * Runs in the connection's own coroutine, so a slow or silent handshake never holds up the accept loop.
     *
     * @param array<string, int|string> $context
     */
    private function encryptConnectionIfDeferred(
        Socket $socket,
        array $context,
    ): bool {
        if (!$this->isTlsHandshakeDeferred) {
            return true;
        }

        try {
            $socket->encrypt(true);
        } catch (Throwable $e) {
            $this->events->record(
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
        // A client that stopped reading holds up its own session's end, never the drain timer or the other sessions.
        $this->startDrainTimeout();
        $this->endSessions($endSession);
    }

    /**
     * @param Closure(ServerProtocolHandler): void $endSession
     */
    private function endSessions(Closure $endSession): void
    {
        foreach ($this->activeHandlers as $handler) {
            Coroutine::create(function () use ($handler, $endSession): void {
                try {
                    $endSession($handler);
                } catch (Throwable $e) {
                    $this->events->record(
                        ServerEvent::ClientNotifyFailed,
                        cause: $e,
                    );
                }
            });
        }
    }

    private function startDrainTimeout(): void
    {
        Coroutine::create(function (): void {
            if (empty($this->activeSockets)) {
                return;
            }

            $allClosed = $this->waitGroup->wait((float) $this->options->getNetworkConfig()->getShutdownTimeout());
            if ($allClosed) {
                return;
            }
            // A retire is no shutdown, and the event that retired the worker already reports its sessions ending.
            if (!$this->isRetired) {
                $this->events->record(
                    ServerEvent::ShutdownForced,
                    ['active_connections' => count($this->activeSockets)],
                );
            }
            foreach ($this->activeSockets as $socket) {
                $socket->close();
            }
        });
    }
}
