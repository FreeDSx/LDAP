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

use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Socket\SocketInterface;
use Throwable;

/**
 * What new connections are accepted and handled under, replaced as a whole by a reload.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServedConfiguration
{
    public function __construct(
        private ServerListenerOptionsInterface $options,
        private ServerProtocolFactoryInterface $protocolFactory,
        private EventLogger $events,
        private ConnectionCeiling $ceiling = new ConnectionCeiling(),
    ) {}

    public function makeHandler(
        SocketInterface $socket,
        ConnectionContext $connection,
    ): ServerProtocolHandler {
        return $this->protocolFactory->make(
            $socket,
            $connection,
        );
    }

    /**
     * Has an open session continue under this configuration, returning whether it can.
     */
    public function switchSession(ServerProtocolHandler $handler): bool
    {
        return $handler->switchTo($this->protocolFactory);
    }

    public function hasSameSchema(self $other): bool
    {
        return $this->protocolFactory->schemaFingerprint() === $other->protocolFactory->schemaFingerprint();
    }

    /**
     * Runs the callback the application set for when the server accepts clients.
     */
    public function notifyReady(): void
    {
        $this->options->getOnServerReady()?->__invoke();
    }

    /**
     * The most connections to the server, with no limit when zero or less.
     */
    public function maxConnections(): int
    {
        return $this->options->getNetworkConfig()->getMaxConnections();
    }

    /**
     * The most connections this one process can serve, with no limit when zero.
     */
    public function maxConnectionsOfProcess(): int
    {
        return $this->ceiling->ofProcess();
    }

    public function acceptTimeout(): float
    {
        return $this->options->getNetworkConfig()->getSocketAcceptTimeout();
    }

    public function shutdownTimeout(): float
    {
        return $this->options->getNetworkConfig()->getShutdownTimeout();
    }

    /**
     * @param array<string, mixed> $context
     */
    public function record(
        ServerEvent $event,
        array $context = [],
        ?Throwable $cause = null,
    ): void {
        $this->events->record(
            $event,
            $context,
            cause: $cause,
        );
    }

    /**
     * For a collaborator that records events of its own.
     */
    public function events(): EventLogger
    {
        return $this->events;
    }
}
