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

namespace FreeDSx\Ldap\Server;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\OpenedSession;
use FreeDSx\Ldap\Protocol\RequestDispatcher;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Socket\SocketInterface;

/**
 * Resolves each accepted connection's protocol handler from its own connection scope.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerProtocolFactory implements ServerProtocolFactoryInterface
{
    public function __construct(
        private Container $container,
        private string $schemaFingerprint = '',
    ) {}

    public function make(
        SocketInterface $socket,
        ConnectionContext $context = new ConnectionContext(),
    ): ServerProtocolHandler {
        return $this->container
            ->forConnection(
                $socket,
                $context,
            )
            ->get(ServerProtocolHandler::class);
    }

    public function resume(OpenedSession $session): RequestDispatcher
    {
        return $this->container
            ->forSession($session)
            ->get(RequestDispatcher::class);
    }

    public function schemaFingerprint(): string
    {
        return $this->schemaFingerprint;
    }
}
