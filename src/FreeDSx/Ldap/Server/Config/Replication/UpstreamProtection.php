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

namespace FreeDSx\Ldap\Server\Config\Replication;

/**
 * How well a replica's connection to its primary keeps a secret, where a unix socket never leaves the machine.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UpstreamProtection
{
    public function __construct(private ConsumerConfig $config) {}

    public function isEncrypted(): bool
    {
        return $this->isUnixSocket()
            || $this->config->getPrimary()->isUseSsl()
            || $this->config->getUseStartTls();
    }

    public function isPrimaryVerified(): bool
    {
        $primary = $this->config->getPrimary();

        return $this->isUnixSocket()
            || ($primary->isSslValidateCert() && !$primary->isSslAllowSelfSigned());
    }

    /**
     * Whether only the primary can read what the replica sends it.
     */
    public function isProtected(): bool
    {
        return $this->isEncrypted()
            && $this->isPrimaryVerified();
    }

    private function isUnixSocket(): bool
    {
        return $this->config->getPrimary()->getTransport() === 'unix';
    }
}
