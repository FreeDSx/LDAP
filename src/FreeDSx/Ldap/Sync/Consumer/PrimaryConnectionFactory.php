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

namespace FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\SyncRepl;

use function array_map;
use function implode;

/**
 * Opens an authenticated connection to the primary using the replica's sync identity (StartTLS then bind).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PrimaryConnectionFactory
{
    /**
     * @param ?Dn $base The base a sync reads whole, or null for the data sync the consumer configures.
     */
    public function __construct(
        private ConsumerConfig $config,
        private ?Dn $base = null,
    ) {}

    /**
     * Syncs the whole of cn=shared, whatever filter the data sync uses, as each node holds all of it.
     */
    public static function forSharedConfiguration(ConsumerConfig $config): self
    {
        return new self(
            $config,
            ConfigDn::Shared->dn(),
        );
    }

    public function syncsSharedConfiguration(): bool
    {
        return $this->base !== null && ConfigDn::Shared->dn()->equals($this->base);
    }

    public function connectLdapClient(): LdapClient
    {
        $client = new LdapClient($this->config->getPrimary());

        if ($this->config->getUseStartTls()) {
            $client->startTls();
        }

        $bind = $this->config->getBind();
        if ($bind !== null) {
            $client->sendAndReceive($bind);
        }

        return $client;
    }

    public function connectSyncRepl(): SyncRepl
    {
        $client = $this->connectLdapClient();

        if ($this->base === null) {
            return $client->syncRepl($this->config->getFilter());
        }

        $sync = $client->syncRepl();
        $sync->request()
            ->base($this->base->toString())
            ->useSubtreeScope();

        return $sync;
    }

    /**
     * Names the primary for logs: each configured server with its port, or its path for a unix socket.
     */
    public function address(): string
    {
        $primary = $this->config->getPrimary();

        return implode(
            ', ',
            array_map(
                static fn(string $server): string => $primary->getTransport() === 'unix'
                    ? $server
                    : $server . ':' . $primary->getPort(),
                $primary->getServers(),
            ),
        );
    }
}
