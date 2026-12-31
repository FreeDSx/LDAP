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

use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Protocol\Session\SessionResumerInterface;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Socket\SocketInterface;

/**
 * Builds the per-connection protocol handler, or continues a session another factory started.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ServerProtocolFactoryInterface extends SessionResumerInterface
{
    public function make(
        SocketInterface $socket,
        ConnectionContext $context = new ConnectionContext(),
    ): ServerProtocolHandler;

    /**
     * Tells whether the connections of two factories use the same stored schema.
     */
    public function schemaFingerprint(): string;
}
