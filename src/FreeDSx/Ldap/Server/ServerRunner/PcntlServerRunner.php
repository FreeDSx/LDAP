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

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\Server\ServerRunner\Pcntl\ConnectionChild;
use FreeDSx\Ldap\Server\ServerRunner\Pcntl\ConnectionChildren;
use FreeDSx\Ldap\Server\ServerRunner\Pcntl\MetricsRelay;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Socket\Exception\AcceptException;
use FreeDSx\Socket\SocketInterface;
use FreeDSx\Socket\SocketServerInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use Throwable;

use function usleep;

/**
 * Uses PNCTL to fork incoming requests and send them to the server protocol handler.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PcntlServerRunner implements ServerRunnerInterface
{
    private SocketServerInterface $server;

    private ConnectionChildren $childProcesses;

    private readonly AcceptBackoff $acceptBackoff;

    private bool $isMainProcess = true;

    /**
     * Used to guard against certain handlers only the owning PID should run.
     */
    private readonly int $ownerPid;

    /**
     * @var list<int> These are the POSIX signals we handle for shutdown purposes.
     */
    private array $handledSignals;

    private bool $isShuttingDown = false;

    private readonly BackgroundTasksInterface $backgroundTasks;

    /**
     * @var array<string, mixed>
     */
    private array $defaultContext;

    public function __construct(
        private readonly RunnerConfiguration $configuration,
        private readonly SocketServerFactory $socketServerFactory,
        private readonly ChildForker $childForker,
        BackgroundTasksInterface $backgroundTasks,
        private readonly ConnectionCapacity $capacity,
        private readonly MetricsRelay $metrics = new MetricsRelay(),
        private readonly ResettableInterface $resettable = new NonResettable(),
        private readonly MetricsRecorderInterface $metricsRecorder = new NullMetricsRecorder(),
    ) {
        $this->childProcesses = new ConnectionChildren();
        $this->acceptBackoff = new AcceptBackoff();

        // We need to be able to handle signals as they come in, regardless of what is going on...
        pcntl_async_signals(true);

        $this->handledSignals = [
            SIGINT,
            SIGTERM,
            SIGQUIT,
        ];
        $this->ownerPid = posix_getpid();
        $this->defaultContext = [
            'pid' => $this->ownerPid,
        ];

        $backgroundTasks->onChildStart($this->enterChild(...));
        $this->backgroundTasks = $backgroundTasks;
    }

    /**
     * @throws EncoderException
     */
    public function run(): void
    {
        $this->metrics->prepare();
        $this->server = $this->socketServerFactory->makeAndBind();

        try {
            $this->acceptClients();
        } catch (Throwable $e) {
            $this->events()->record(
                ServerEvent::ServerAcceptFailed,
                cause: $e,
            );

            throw $e;
        } finally {
            if ($this->isMainProcess) {
                $this->handleServerShutdown();
            }
        }
    }

    private function isConnectionLimitReached(): bool
    {
        $maxConnections = $this->maxConnections();

        return $maxConnections > 0
            && count($this->childProcesses) >= $maxConnections;
    }

    private function maxConnections(): int
    {
        return $this->capacity->maxConnections($this->options()->getNetworkConfig());
    }

    /**
     * Reaps the children that have ended, so none is left a zombie, and refreshes cn=monitor from the rest.
     */
    private function cleanUpChildProcesses(): void
    {
        $reaped = $this->childProcesses->reapExited();

        foreach ($reaped as $child) {
            $this->recordClosedChild($child);
        }

        $this->metrics->sweep(
            $reaped,
            $this->childProcesses->all(),
        );
    }

    private function recordClosedChild(ChildProcess $child): void
    {
        $this->events()->record(
            ServerEvent::ClientClosed,
            ['child_pid' => $child->getPid()],
        );
    }

    /**
     * Accept clients from the socket server in a loop with a timeout. This lets us to periodically check existing
     * children processes as we listen for new ones.
     */
    private function acceptClients(): void
    {
        $this->installServerSignalHandlers();
        $this->events()->record(ServerEvent::ServerStarted);
        $this->metrics->serverStarted();
        $this->options()->getOnServerReady()?->__invoke();
        // A child dropping a connection it inherits ends the database session it shares with this process.
        $this->resettable->reset();
        $this->backgroundTasks->start();

        do {
            $this->backgroundTasks->tick();
            try {
                $socket = $this->server->accept($this->options()->getNetworkConfig()->getSocketAcceptTimeout());
            } catch (AcceptException $e) {
                $this->waitToAccept($this->acceptBackoff->failed(
                    $e,
                    $this->events(),
                ));

                continue;
            }

            if ($this->isShuttingDown) {
                if ($socket) {
                    $this->events()->record(
                        ServerEvent::ClientRejected,
                        [EventContext::REASON => 'shutting_down']
                            + ConnectionContext::forSocket($socket)->toLogContext(),
                    );
                    $socket->close();
                }

                break;
            }

            // If there was no client received, we still want to clean up any children that have stopped.
            if ($socket === null) {
                $this->cleanUpChildProcesses();

                continue;
            }
            $this->acceptBackoff->accepted($this->events());

            if ($this->isConnectionLimitReached()) {
                $this->cleanUpChildProcesses();
            }

            if ($this->isConnectionLimitReached()) {
                $this->events()->record(
                    ServerEvent::ClientRejected,
                    [
                        EventContext::REASON => 'connection_limit',
                        'max_connections' => $this->maxConnections(),
                    ] + ConnectionContext::forSocket($socket)->toLogContext(),
                );
                $this->metrics->connectionRejected();

                $socket->close();

                continue;
            }

            $reporter = $this->metrics->openChildReporter();

            // Signals stay blocked across the fork until the child installs its own handlers.
            try {
                $this->childForker->start(
                    'client',
                    fn(): never => $this->runConnectionChild(
                        $socket,
                        $reporter,
                    ),
                    fn(ChildProcess $child) => $this->childProcesses->add(
                        $child,
                        $this->servedSchema(),
                    ),
                    fn(ChildProcess $child) => $this->runAfterChildStarted(
                        $child,
                        $socket,
                    ),
                    $reporter,
                );
            } catch (ForkFailedException $e) {
                $this->refuseUnstartedClient(
                    $socket,
                    $e,
                );
            }
            // Use the shutdown flag, not the socket state (not reliable after forking)
        } while (!$this->isShuttingDown);
    }

    private function servedSchema(): string
    {
        return $this->configuration->protocolFactory()->schemaFingerprint();
    }

    /**
     * Waits out an accept back-off, reaping the children that end meanwhile.
     */
    private function waitToAccept(float $seconds): void
    {
        usleep((int) ($seconds * 1_000_000));
        $this->reapUnlessShuttingDown();
    }

    /**
     * Turns away a client whose connection child could not be started.
     */
    private function refuseUnstartedClient(
        SocketInterface $socket,
        ForkFailedException $failure,
    ): void {
        $this->events()->record(
            ServerEvent::ClientRejected,
            [EventContext::REASON => 'not_started'] + ConnectionContext::forSocket($socket)->toLogContext(),
            cause: $failure,
        );
        $this->metrics->connectionRejected();
        $socket->close();
        $this->reapUnlessShuttingDown();
    }

    /**
     * A shutdown signal handled meanwhile has already reaped and removed the cn=monitor snapshot.
     */
    private function reapUnlessShuttingDown(): void
    {
        if ($this->isShuttingDown) {
            return;
        }

        $this->cleanUpChildProcesses();
    }

    private function isOwnerProcess(): bool
    {
        return posix_getpid() === $this->ownerPid;
    }

    /**
     * Install signal handlers responsible for ending all child processes gracefully, sending a SIG_KILL if necessary.
     */
    private function installServerSignalHandlers(): void
    {
        foreach ($this->handledSignals as $signal) {
            pcntl_signal(
                $signal,
                function () {
                    $this->handleServerShutdown();
                },
            );
        }
        pcntl_signal(
            SIGHUP,
            fn() => $this->reload(),
        );
        // Sent by a child that refused a write because its schema is outdated.
        pcntl_signal(
            SIGURG,
            fn() => $this->reloadForClient(),
        );
        // A handler rather than ignoring them keeps one sent to a child forked before it installs its own pending.
        foreach ([SIGUSR1, SIGUSR2] as $signal) {
            pcntl_signal(
                $signal,
                static fn(): null => null,
            );
        }
    }

    private function reload(): void
    {
        if (!$this->isOwnerProcess() || $this->isShuttingDown) {
            return;
        }

        $reloaded = $this->configuration->reload($this->defaultContext);

        // A reload may read storage, and the children forked after it must not inherit that connection.
        $this->resettable->reset();
        $this->childProcesses->signalOutdated(
            $this->servedSchema(),
            SIGURG,
        );

        if ($this->configuration->isFollowed()) {
            $this->childProcesses->signal($reloaded ? SIGUSR1 : SIGUSR2);
        }

        if ($reloaded) {
            $this->metrics->serverReloaded();
        }
    }

    private function reloadForClient(): void
    {
        if ($this->configuration->canReloadForClient()) {
            $this->reload();
        }
    }

    /**
     * Attempts to shut down the server end all child processes in a graceful way...
     *
     *     1. Set a marker on the class signaling we are shutting down. This will reject incoming clients.
     *     2. First sends a SIG_TERM to all child processes asking them to shut down and send a notice to the client.
     *     3. Waits for child processes to stop / clean them up.
     *     4. Force ends any remaining child process after a max time by sending a SIG_KILL.
     *     5. Stops the main socket server process.
     */
    private function handleServerShutdown(): void
    {
        if (!$this->isOwnerProcess()) {
            return;
        }
        // Want to make sure we are only handling this once...
        if ($this->isShuttingDown) {
            return;
        }
        $this->isShuttingDown = true;
        $this->events()->record(ServerEvent::ShutdownStarted);

        // Ask nicely first...
        $this->backgroundTasks->stop();
        $this->childProcesses->signal(SIGTERM);
        $this->events()->record(ServerEvent::ShutdownDraining);

        $waitTime = 0;
        while (!$this->childProcesses->isEmpty()) {
            // If we reach the shutdown timeout, attempt to force end them and then stop.
            if ($waitTime >= $this->options()->getNetworkConfig()->getShutdownTimeout()) {
                $this->forceEndChildProcesses();

                break;
            }
            $this->cleanUpChildProcesses();

            // We are still waiting for some children to shut down, wait on them.
            if (!$this->childProcesses->isEmpty()) {
                sleep(1);
                $waitTime += 1;
            }
        }

        $this->server->close();
        $this->metrics->remove();
        $this->events()->record(ServerEvent::ShutdownCompleted);
    }

    /**
     * Drops what the fork inherited from the parent, then serves the connection and exits.
     *
     * @throws EncoderException
     */
    private function runConnectionChild(
        SocketInterface $socket,
        ?ChildReporter $reporter,
    ): never {
        // Without disturbing the accept loop or the connections still in flight.
        $this->server->close(shutdown: false);
        $this->childProcesses->releaseInherited();
        $this->backgroundTasks->releaseInherited();
        $this->isMainProcess = false;

        (new ConnectionChild(
            $this->configuration,
            $this->resettable,
            $this->childForker,
            $this->socketServerFactory->isTlsHandshakeDeferred(),
            $this->handledSignals,
            $this->metricsRecorder,
        ))->run(
            $socket,
            $reporter,
        );
    }

    /**
     * Prepare a freshly forked background-task child: drop the inherited server socket, connections, task channels and
     * signal handlers, then reset inherited per-connection state.
     */
    private function enterChild(): void
    {
        $this->server->close(shutdown: false);
        $this->childProcesses->releaseInherited();
        $this->backgroundTasks->releaseInherited();
        $this->isMainProcess = false;

        // A sweep child is terminated by SIGTERM; the replica daemon installs its own handlers when it runs.
        foreach ($this->handledSignals as $signal) {
            pcntl_signal(
                $signal,
                SIG_DFL,
            );
        }
        pcntl_signal(
            SIGHUP,
            SIG_IGN,
        );

        $this->resettable->reset();
    }

    /**
     * Releases the parent's copy of a tracked child's connection, and reaps the children that have ended.
     */
    private function runAfterChildStarted(
        ChildProcess $child,
        SocketInterface $socket,
    ): void {
        // The child owns the connection now and the parent keeps no descriptor for it.
        $socket->close(shutdown: false);
        $this->metrics->childStarted();
        $this->events()->record(
            ServerEvent::ClientConnected,
            ['child_pid' => $child->getPid()] + ConnectionContext::forSocket($socket)->toLogContext(),
        );
        $this->cleanUpChildProcesses();
    }

    /**
     * After try to stop processes nicely, we instead:
     *
     *      1. Clean up and existing processes.
     *      2. Send a SIG_KILL to each child, and wait until it is gone.
     *      3. Clean up the list of child processes.
     */
    private function forceEndChildProcesses(): void
    {
        // One last check before we force end them all.
        $this->cleanUpChildProcesses();
        if ($this->childProcesses->isEmpty()) {
            return;
        }

        $this->events()->record(
            ServerEvent::ShutdownForced,
            ['active_connections' => count($this->childProcesses)],
        );
        $this->childProcesses->kill();
        $this->cleanUpChildProcesses();
    }

    private function options(): ServerListenerOptionsInterface
    {
        return $this->configuration->options();
    }

    private function events(): EventLogger
    {
        return $this->configuration->events()->withContext($this->defaultContext);
    }
}
