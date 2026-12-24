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

namespace FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\ProviderConfig;

/**
 * The replication settings every node of a topology adopts from its stored cn=replication entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReplicationSettings
{
    /**
     * @throws InvalidArgumentException when an interval is not positive, which would run its task without pause
     */
    public function __construct(
        private bool $requireConfidentiality = ProviderConfig::DEFAULT_REQUIRE_CONFIDENTIALITY,
        private float $pollInterval = ProviderConfig::DEFAULT_POLL_INTERVAL,
        private float $forwardInterval = ConsumerConfig::DEFAULT_FORWARD_INTERVAL,
        private RetentionPolicy $retention = new RetentionPolicy(),
    ) {
        if ($pollInterval <= 0) {
            throw new InvalidArgumentException('The sync poll interval must be greater than zero.');
        }
        if ($forwardInterval <= 0) {
            throw new InvalidArgumentException('The forward interval must be greater than zero.');
        }
    }

    /**
     * Whether a sync, a forward or a node secret is refused over a connection that is not TLS or a unix socket.
     */
    public function isRequireConfidentiality(): bool
    {
        return $this->requireConfidentiality;
    }

    /**
     * Seconds between journal polls; also bounds change-delivery latency and dead-peer detection.
     */
    public function getPollInterval(): float
    {
        return $this->pollInterval;
    }

    /**
     * Seconds queued bind state waits before the next attempt to forward it to the primary.
     */
    public function getForwardInterval(): float
    {
        return $this->forwardInterval;
    }

    public function getRetention(): RetentionPolicy
    {
        return $this->retention;
    }
}
