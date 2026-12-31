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

namespace FreeDSx\Ldap\Server\ServerRunner\Pcntl;

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Socket\SocketInterface;
use Throwable;

use function array_merge;
use function pcntl_signal;
use function posix_getpid;
use function posix_kill;
use function register_shutdown_function;

use const SIGKILL;

/**
 * Serves one connection in the child the forking runner started for it, then records how it closed and exits.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ConnectionChild
{
    private bool $isShuttingDown = false;

    /**
     * @param list<int> $shutdownSignals Each ends the session with a notice of disconnection.
     */
    public function __construct(
        private readonly RunnerConfiguration $configuration,
        private readonly ResettableInterface $resettable,
        private readonly ChildForker $childForker,
        private readonly bool $isTlsHandshakeDeferred,
        private readonly array $shutdownSignals,
        private readonly MetricsRecorderInterface $metricsRecorder,
    ) {}

    public function run(
        SocketInterface $socket,
        ?ChildReporter $reporter,
    ): never {
        $reporter?->inChild();
        $connection = ConnectionContext::forSocket(
            $socket,
            pid: posix_getpid(),
        );

        $closeReason = null;
        try {
            $closeReason = $this->serve(
                $socket,
                $connection,
            );
        } catch (Throwable $e) {
            $this->configuration->events()->record(
                ServerEvent::ClientError,
                $connection->toLogContext(),
                cause: $e,
            );
        } finally {
            if ($closeReason !== null) {
                $this->metricsRecorder->record($closeReason);
            }
            $reporter?->finish();
        }

        $this->exitWithoutTeardown($socket);
    }

    /**
     * Ends the process before PHP frees what it inherited from the parent, which copies each memory page it touches.
     */
    private function exitWithoutTeardown(SocketInterface $socket): never
    {
        // The order matters:
        //  - signals are blocked first, since a late reload could reopen storage
        //  - storage is released before the kill, letting a database see a clean close
        //  - the kill is registered last, letting earlier shutdown functions still run
        $this->childForker->blockSignals();
        $socket->close();
        $this->resettable->reset();
        register_shutdown_function(static fn(): bool => posix_kill(
            posix_getpid(),
            SIGKILL,
        ));

        exit();
    }

    /**
     * Prepares the connection and serves its session, returning how it closed.
     *
     * @throws EncoderException
     */
    private function serve(
        SocketInterface $socket,
        ConnectionContext $connection,
    ): ?ConnectionObservation {
        $this->resettable->reset();
        $context = $connection->toLogContext();

        if (!$this->encryptConnectionIfDeferred($socket, $context)) {
            $socket->close();

            return null;
        }

        $protocolHandler = $this->configuration->protocolFactory()->make(
            $socket,
            $connection,
        );
        $this->installSignalHandlers(
            $protocolHandler,
            $context,
        );
        $this->childForker->unblockSignals();

        return $protocolHandler->handle();
    }

    /**
     * Negotiate TLS for connections whose handshake the listener left to the handler.
     *
     * @param array<string, mixed> $context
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
            $this->configuration->events()->record(
                ServerEvent::ClientTlsFailed,
                $context,
                cause: $e,
            );

            return false;
        }

        return true;
    }

    /**
     * @param array<string, scalar> $context
     */
    private function installSignalHandlers(
        ServerProtocolHandler $protocolHandler,
        array $context,
    ): void {
        foreach ($this->shutdownSignals as $signal) {
            pcntl_signal(
                $signal,
                fn() => $this->shutDown(
                    $protocolHandler,
                    array_merge(
                        $context,
                        ['signal' => $signal],
                    ),
                ),
            );
        }
        // Children ignore SIGHUP so terminal hangups don't kill them; the parent asks them to reload with SIGUSR1.
        pcntl_signal(
            SIGHUP,
            SIG_IGN,
        );
        pcntl_signal(
            SIGUSR1,
            fn() => $this->followReload(
                $protocolHandler,
                array_merge(
                    $context,
                    ['signal' => SIGUSR1],
                ),
            ),
        );
        // Sent when the parent's reload failed, which leaves only what the directory stores to read again.
        pcntl_signal(
            SIGUSR2,
            fn() => $this->configuration->reread(),
        );
        // Sent when the parent serves another schema than the one this child was last told of.
        pcntl_signal(
            SIGURG,
            fn() => $this->switchSchema(
                $protocolHandler,
                array_merge(
                    $context,
                    ['signal' => SIGURG],
                ),
            ),
        );
    }

    /**
     * @param array<string, scalar> $context
     */
    private function shutDown(
        ServerProtocolHandler $protocolHandler,
        array $context,
    ): void {
        if ($this->isShuttingDown) {
            return;
        }

        $this->isShuttingDown = true;
        try {
            $protocolHandler->shutdown();
        } catch (Throwable $e) {
            $this->recordNotifyFailed(
                $e,
                $context,
            );
        }
    }

    /**
     * The parent already reloaded, so a child that cannot follow ends its session.
     *
     * @param array<string, scalar> $context
     */
    private function followReload(
        ServerProtocolHandler $protocolHandler,
        array $context,
    ): void {
        if ($this->isShuttingDown) {
            return;
        }

        if ($this->configuration->follow($context)) {
            return;
        }

        $this->endAsUnavailable(
            $protocolHandler,
            $context,
        );
    }

    /**
     * @param array<string, scalar> $context
     */
    private function switchSchema(
        ServerProtocolHandler $protocolHandler,
        array $context,
    ): void {
        if ($protocolHandler->switchTo($this->configuration)) {
            return;
        }

        $this->endAsUnavailable(
            $protocolHandler,
            $context,
        );
    }

    /**
     * @param array<string, scalar> $context
     */
    private function endAsUnavailable(
        ServerProtocolHandler $protocolHandler,
        array $context,
    ): void {
        if ($this->isShuttingDown) {
            return;
        }

        $this->isShuttingDown = true;
        try {
            $protocolHandler->endAsUnavailable();
        } catch (Throwable $e) {
            $this->recordNotifyFailed(
                $e,
                $context,
            );
        }
    }

    /**
     * @param array<string, scalar> $context
     */
    private function recordNotifyFailed(
        Throwable $e,
        array $context,
    ): void {
        $this->configuration->events()->record(
            ServerEvent::ClientNotifyFailed,
            $context,
            cause: $e,
        );
    }
}
