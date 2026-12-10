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

/**
 * Whether the listener's connections are, or can become, unreadable in transit.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ListenerProtection
{
    /**
     * @param bool $tlsAvailable Whether the TLS extension StartTLS needs is loaded.
     */
    public function __construct(
        private NetworkConfig $network,
        private bool $tlsAvailable,
    ) {}

    /**
     * Whether every connection is protected from its first byte, through LDAPS or a unix socket.
     */
    public function protectsEveryConnection(): bool
    {
        return $this->network->isUseSsl()
            || $this->network->isUnixSocket();
    }

    /**
     * Whether a connection can be protected at all, counting one that completes StartTLS.
     */
    public function canProtectConnections(): bool
    {
        return $this->protectsEveryConnection()
            || ($this->network->getSslCert() !== null && $this->tlsAvailable);
    }
}
