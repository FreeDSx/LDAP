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

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Control\Sync\SyncSchemaControl;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\PrimaryBinder;
use FreeDSx\Ldap\Sync\Consumer\Schema\DataSyncSchema;
use FreeDSx\Ldap\Sync\SyncRepl;
use FreeDSx\Socket\Io\Waiter\StreamWaiterInterface;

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
    private ClientOptions $primary;

    /**
     * @param ?StreamWaiterInterface $streamWaiter How a connection waits under the runner of this server, or null for one that blocks.
     * @param ?Dn $base The base a sync reads whole, or null for the data sync the consumer configures.
     * @param ?ClientOptions $primary The options to connect with, or null for those the consumer configures.
     * @param ?DataSyncSchema $schema The schema the data sync names, or null for a connection that does not sync data.
     */
    public function __construct(
        private ConsumerConfig $config,
        private PrimaryBinder $binder,
        private ?StreamWaiterInterface $streamWaiter,
        private ?Dn $base = null,
        ?ClientOptions $primary = null,
        private ?DataSyncSchema $schema = null,
    ) {
        $this->primary = $primary ?? $config->getPrimary();
    }

    /**
     * Syncs the whole of cn=shared, whatever filter the data sync uses, as each node holds all of it.
     */
    public static function forSharedConfiguration(
        ConsumerConfig $config,
        PrimaryBinder $binder,
        ?StreamWaiterInterface $streamWaiter,
    ): self {
        return new self(
            $config,
            $binder,
            $streamWaiter,
            ConfigDn::Shared->dn(),
        );
    }

    /**
     * Connects with a read timeout of its own, leaving the options the replica's other tasks share as they are.
     */
    public function withReadTimeout(int $seconds): self
    {
        return new self(
            $this->config,
            $this->binder,
            $this->streamWaiter,
            $this->base,
            (clone $this->primary)->setTimeoutRead($seconds),
            $this->schema,
        );
    }

    /**
     * Whether the sync names a schema the replica has yet to receive.
     */
    public function isAwaitingSchema(): bool
    {
        return $this->schema?->isAwaited() === true;
    }

    /**
     * Adopts the stored schema for a data sync about to start and names it to the primary.
     */
    public function nameSchema(SyncRepl $sync): void
    {
        if ($this->schema === null) {
            return;
        }

        $sync->controls()->add(new SyncSchemaControl($this->schema->adopt()->fingerprint));
    }

    public function syncsSharedConfiguration(): bool
    {
        return $this->base !== null && ConfigDn::Shared->dn()->equals($this->base);
    }

    /**
     * Makes a client that is not connected yet.
     */
    public function makeClient(): LdapClient
    {
        return new LdapClient((clone $this->primary)->setStreamWaiter($this->streamWaiter));
    }

    public function connect(LdapClient $client): void
    {
        if ($this->config->getUseStartTls()) {
            $client->startTls();
        }

        $this->binder->bind($client);
    }

    public function connectSyncRepl(LdapClient $client): SyncRepl
    {
        $this->connect($client);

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
    public static function addressOf(ClientOptions $primary): string
    {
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
