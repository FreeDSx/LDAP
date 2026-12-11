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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\Replication\ProviderConfig;

/**
 * The one replication role a server plays, if any, and its identity within the topology.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ReplicationConfig
{
    /**
     * @param ?NodeId $id Required with either role.
     *
     * @throws InvalidArgumentException when a role is given without an id, or both roles are given
     */
    public function __construct(
        private readonly ?NodeId $id = null,
        private ?ProviderConfig $provider = null,
        private ?ConsumerConfig $consumer = null,
    ) {
        if ($id === null && ($provider !== null || $consumer !== null)) {
            throw new InvalidArgumentException('A server with a replication role needs a node id.');
        }
        if ($provider !== null && $consumer !== null) {
            throw new InvalidArgumentException('A server is either a provider or a replica, not both.');
        }
    }

    public function __clone()
    {
        $this->provider = $this->provider === null
            ? null
            : clone $this->provider;
        $this->consumer = $this->consumer === null
            ? null
            : clone $this->consumer;
    }

    /**
     * A primary that serves sync to downstream consumers.
     */
    public static function forProvider(
        NodeId $id,
        ?ProviderConfig $provider = null,
    ): self {
        return new self(
            $id,
            provider: $provider ?? new ProviderConfig(),
        );
    }

    /**
     * A read-only replica that mirrors an upstream primary.
     */
    public static function forReplica(
        NodeId $id,
        ConsumerConfig $consumer,
    ): self {
        return new self(
            $id,
            consumer: $consumer,
        );
    }

    /**
     * This server's name in the topology, which only a server with no replication role may go without.
     */
    public function getId(): ?NodeId
    {
        return $this->id;
    }

    /**
     * The identity stamped on the changes this server authors and carried in the sync cookie.
     */
    public function getOrigin(): ReplicaId
    {
        return $this->id?->toOrigin() ?? ReplicaId::local();
    }

    public function getProvider(): ?ProviderConfig
    {
        return $this->provider;
    }

    public function getConsumer(): ?ConsumerConfig
    {
        return $this->consumer;
    }

    /**
     * Whether this server serves sync to downstream consumers.
     */
    public function isProvider(): bool
    {
        return $this->provider !== null;
    }

    /**
     * Whether this server mirrors an upstream primary.
     */
    public function isConsumer(): bool
    {
        return $this->consumer !== null;
    }
}
