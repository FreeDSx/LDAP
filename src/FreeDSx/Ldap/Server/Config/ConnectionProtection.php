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

namespace FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Protocol\Queue\ConnectionControl;

/**
 * Whether a client's connection cannot be read in transit.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConnectionProtection
{
    /**
     * @param bool $isUnixSocket Whether the listener is a unix socket, whose connections never traverse a network.
     */
    public function __construct(
        private ConnectionControl $connection,
        private bool $isUnixSocket,
    ) {}

    public function isProtected(): bool
    {
        return $this->isUnixSocket
            || $this->connection->isEncrypted();
    }
}
