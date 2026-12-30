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
use FreeDSx\Ldap\Container\CarriedServices;
use FreeDSx\Ldap\Container\Provider\ContainerProviderInterface;
use FreeDSx\Ldap\Protocol\Factory\ServerProtocolHandlerFactory;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicyFactory;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryIndexShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeapReading;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\PendingLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Config\Replication\UpstreamProtection;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\OwnNode;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Initialization\Advisory\CleartextBindAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\CleartextPasswordStorageAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\CredentialHashFloorAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\SqliteHeapLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\UnsatisfiableConfidentialityAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\UnsatisfiableReplicationConfidentialityAdvisory;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\Requirement\InMemoryIndexesRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ManagerPasswordRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaCheckpointRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaNodeBindRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaStorageRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaSyncBaseRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaUpstreamConfidentialityRequirement;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\ServerProtocolFactory;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\ProcessTraits;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\StorageRuntimeInterface;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;

/**
 * Registers what the listener needs to run a directory server, check its configuration and reload it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class DirectoryServerContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            HeldRequestSize::class => $this->makeHeldRequestSize(...),
            ListenerProtection::class => static fn(Container $c): ListenerProtection => new ListenerProtection(
                $c->get(ServerOptions::class)->getNetworkConfig(),
                extension_loaded('openssl'),
            ),
            ServerProtocolFactory::class => $this->makeServerProtocolFactory(...),
            ServerProtocolFactoryInterface::class => static fn(Container $c): ServerProtocolFactoryInterface => $c->get(ServerProtocolFactory::class),
            ServerProtocolHandlerFactory::class => $this->makeServerProtocolHandlerFactory(...),
            ProcessTraits::class => static fn(Container $c): ProcessTraits => ProcessTraits::ofDirectory(
                $c->get(ServerOptions::class)->getDatabaseConfig()->getStorageConfig(),
                $c->get(WorkerLimits::class),
            ),
            // The listener adds its own checks to these.
            ConfigurationChecks::class => $this->makeConfigurationChecks(...),
            ResettableInterface::class => $this->makeResettable(...),
            CarriedServices::class => $this->makeCarriedServices(...),
            WorkerLimits::class => static fn(Container $c): WorkerLimits => WorkerLimits::of(
                $c->get(ServerOptions::class)->getRunnerConfig(),
                $c->get(ServerOptions::class)->getDatabaseConfig()->getStorageConfig(),
            ),
        ];
    }

    /**
     * Only PDO storage translates a search's filter to SQL and keeps that translation while the search streams.
     */
    private function makeHeldRequestSize(Container $container): HeldRequestSize
    {
        $translatesFilters = $container->get(ServerOptions::class)
            ->getDatabaseConfig()
            ->getStorageConfig() instanceof PdoConfig;

        return new HeldRequestSize(bytesPerSearchLeaf: $translatesFilters
            ? HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF
            : 0);
    }

    private function makeServerProtocolFactory(Container $container): ServerProtocolFactory
    {
        return new ServerProtocolFactory($container);
    }

    private function makeServerProtocolHandlerFactory(Container $container): ServerProtocolHandlerFactory
    {
        return new ServerProtocolHandlerFactory($container->get(ServerOptions::class));
    }

    private function makeConfigurationChecks(Container $container): ConfigurationChecks
    {
        return new ConfigurationChecks(
            $this->makeRequirements($container),
            $this->makeAdvisories($container),
            $this->makeServedAdvisories($container),
        );
    }

    /**
     * Only a connection is held across a fork; in-memory storage lives in the process either way.
     */
    private function makeResettable(Container $container): ResettableInterface
    {
        return $container->get(ServerOptions::class)->getDatabaseConfig()->getStorageConfig() instanceof PdoConfig
            ? $container->get(PdoConnection::class)
            : new NonResettable();
    }

    /**
     * What a reloaded generation must share instead of building its own.
     */
    private function makeCarriedServices(Container $container): CarriedServices
    {
        $options = $container->get(ServerOptions::class);
        $storage = $options->getDatabaseConfig()->getStorageConfig() instanceof PdoConfig
            ? $this->carriedPdoStorage($container)
            : $this->carriedInMemoryStorage($container);
        $carried = new CarriedServices([
            ...$storage,
            ReloadableAccessControl::class => $container->get(ReloadableAccessControl::class),
            // Kept only for tests that replace it.
            AccessPolicyFactory::class => $container->get(AccessPolicyFactory::class),
            // Kept since a reload never changes the runner.
            StorageRuntimeInterface::class => $container->get(StorageRuntimeInterface::class),
        ]);

        // Kept so a reload never moves the scope a replica's data sync is checked against, as the sync keeps its own.
        return $options->getConsumerConfig() === null
            ? $carried
            : $carried->with([DataSyncReadiness::class => $container->get(DataSyncReadiness::class)]);
    }

    /**
     * Shares the connection and writer so a reloaded generation never opens or starts another.
     *
     * @return array<class-string, object>
     */
    private function carriedPdoStorage(Container $container): array
    {
        return [
            PdoConnection::class => $container->get(PdoConnection::class),
            WriterQueueInterface::class => $container->get(WriterQueueInterface::class),
            NamingContextKeys::class => $container->get(NamingContextKeys::class),
            // Shared with the data sync, which holds parked links while a refresh runs.
            PendingLinkWriter::class => $container->get(PendingLinkWriter::class),
            // The substring index is chosen when the storage first connects, which a reloaded generation never does.
            SubstringIndexSelection::class => $container->get(SubstringIndexSelection::class),
        ];
    }

    /**
     * The entries live in this instance and would be lost with it.
     *
     * @return array<class-string, object>
     */
    private function carriedInMemoryStorage(Container $container): array
    {
        $storage = [InMemoryStorage::class => $container->get(InMemoryStorage::class)];

        // A reloaded generation keeps the journal's records and builds its own audit decorator around them.
        return $container->get(ServerOptions::class)->getChangeJournalConfig() === null
            ? $storage
            : $storage + [InMemoryChangeJournal::class => $container->get(InMemoryChangeJournal::class)];
    }

    /**
     * What the directory warns about the configuration it serves, as each one is adopted.
     *
     * @return list<AdvisoryInterface>
     */
    private function makeServedAdvisories(Container $container): array
    {
        $options = $container->get(ServerOptions::class);
        $settings = $container->get(ServedSettings::class);
        $requirement = $settings->auth->getRequireConfidentiality();
        $protection = $container->get(ListenerProtection::class);

        return [
            new CleartextBindAdvisory(
                $requirement,
                $protection,
            ),
            new UnsatisfiableConfidentialityAdvisory(
                $requirement,
                $protection,
            ),
            new UnsatisfiableReplicationConfidentialityAdvisory(
                $options->getReplicationConfig()->isProvider() && $settings->replication->isRequireConfidentiality(),
                $protection,
            ),
        ];
    }

    /**
     * What the directory warns about when it starts.
     *
     * @return list<AdvisoryInterface>
     */
    private function makeAdvisories(Container $container): array
    {
        $options = $container->get(ServerOptions::class);
        $advisories = [
            ...$container->get(StorageRuntimeInterface::class)->checks($options)->startupAdvisories(),
            new CleartextPasswordStorageAdvisory($options->getPasswordConfig()->getStorage()),
            new CredentialHashFloorAdvisory(
                $options->getPasswordConfig()->getStorage(),
                $container->get(CredentialHashFloor::class),
            ),
        ];

        if (!$options->getDatabaseConfig()->getStorageConfig() instanceof PdoConfig) {
            return $advisories;
        }
        $advisories[] = new SqliteHeapLimitAdvisory($container->get(SqliteHeapReading::class));

        return $advisories;
    }

    /**
     * What serving connections needs of the configuration, beyond what the directory itself does.
     *
     * @return list<RequirementInterface>
     */
    private function makeRequirements(Container $container): array
    {
        $options = $container->get(ServerOptions::class);

        $requirements = [
            new ManagerPasswordRequirement(
                $options->getInitialSettings()->getManagerPassword(),
                $container->get(PasswordStorageService::class),
                $container->get(CredentialHashFloor::class),
            ),
            new ReplicaStorageRequirement($options),
            ...$container->get(StorageRuntimeInterface::class)->checks($options)->requirements(),
        ];

        if (!$options->getDatabaseConfig()->getStorageConfig() instanceof PdoConfig) {
            $requirements[] = new InMemoryIndexesRequirement(
                $container->get(InMemoryStorage::class)->indexShape(),
                MemoryIndexShape::of(
                    $container->get(LinkedAttributes::class),
                    $container->get(MemoryEqualityKeys::class),
                ),
            );
        }

        $consumer = $options->getConsumerConfig();
        if ($consumer !== null) {
            $requirements[] = new ReplicaUpstreamConfidentialityRequirement(
                $consumer,
                new UpstreamProtection($consumer),
            );
            $requirements[] = new ReplicaCheckpointRequirement($consumer);
            $requirements[] = new ReplicaSyncBaseRequirement(
                $consumer,
                $container->get(NamingContextRegistry::class),
                $container->get(AttributeTypeSpelling::class),
            );
            $requirements[] = new ReplicaNodeBindRequirement(
                $consumer,
                $container->get(OwnNode::class),
            );
        }

        return $requirements;
    }
}
