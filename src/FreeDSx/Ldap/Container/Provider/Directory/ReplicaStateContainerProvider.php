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

namespace FreeDSx\Ldap\Container\Provider\Directory;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\Provider\ContainerProviderInterface;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\ServedSchemas;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonceStore;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use FreeDSx\Ldap\Sync\Consumer\Readiness\SyncStateInitializer;
use FreeDSx\Ldap\Sync\Consumer\Schema\DataSyncSchema;

/**
 * Registers what a replica stores about its own syncs and its bind to the primary.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ReplicaStateContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            NodeNonceStore::class => static fn(Container $c): NodeNonceStore => new NodeNonceStore(
                $c->get(ReadEntryInterface::class),
                $c->get(WriteEntryInterface::class),
                $c->get(TransactionalWriteInterface::class),
                $c->get(RowLockableInterface::class),
            ),
            DataSyncMarker::class => static fn(Container $c): DataSyncMarker => new DataSyncMarker(
                $c->get(ReadEntryInterface::class),
                $c->get(WriteEntryInterface::class),
            ),
            DataSyncReadiness::class => $this->makeDataSyncReadiness(...),
            DataSyncSchema::class => static fn(Container $c): DataSyncSchema => new DataSyncSchema(
                $c->get(ServedSchemas::class),
                $c->get(SharedSyncState::class),
                $c->get(DataSyncMarker::class),
            ),
            SharedSyncState::class => static fn(Container $c): SharedSyncState => new SharedSyncState(
                $c->get(ReadEntryInterface::class),
                $c->get(WriteEntryInterface::class),
            ),
            SyncStateInitializer::class => $this->makeSyncStateInitializer(...),
        ];
    }

    /**
     * Built from the options the server started with, which are the ones its data sync keeps through any reload.
     */
    private function makeDataSyncReadiness(Container $container): DataSyncReadiness
    {
        $config = $container->get(ServerOptions::class)->getConsumerConfig()
            ?? throw new RuntimeException('Only a replica has a data sync to be ready.');

        return new DataSyncReadiness(
            $container->get(DataSyncMarker::class),
            DataSyncScope::of(
                $config,
                $container->get(AttributeTypeSpelling::class),
            ),
        );
    }

    private function makeSyncStateInitializer(Container $container): SyncStateInitializer
    {
        return new SyncStateInitializer(
            $container->get(DataSyncMarker::class),
            $container->get(SharedSyncState::class),
            $container->get(ServerOptions::class)->getReplicationConfig(),
        );
    }
}
