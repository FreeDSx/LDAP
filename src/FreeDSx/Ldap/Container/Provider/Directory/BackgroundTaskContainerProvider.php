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
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Container\OpenedStorage;
use FreeDSx\Ldap\Container\Provider\ContainerProviderInterface;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DeferredLinksInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionSweeper;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaTransaction;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationSettingsSourceInterface;
use FreeDSx\Ldap\Server\Config\Replication\UpstreamProtection;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\OwnNode;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsFlushInterface;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\LdapClientForwardStateSender;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\PasswordPolicyForwarder;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\PasswordPolicyForwardWorker;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Process\ProcessRuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\RuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\SocketRuntimeInterface;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BackoffSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTasks;
use FreeDSx\Ldap\Server\System\Process\Signals\PcntlShutdownSignals;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\PrimaryBinder;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\RotatableBind;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonceStore;
use FreeDSx\Ldap\Sync\Consumer\Credential\Rotation\NodePasswordRotator;
use FreeDSx\Ldap\Sync\Consumer\Credential\Rotation\RotationRequest;
use FreeDSx\Ldap\Sync\Consumer\LdapReplica;
use FreeDSx\Ldap\Sync\Consumer\LinkedValueFilter;
use FreeDSx\Ldap\Sync\Consumer\MovedAsideEntries;
use FreeDSx\Ldap\Sync\Consumer\PasswordStateSettlingCheckpoint;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncCompletionApplier;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use FreeDSx\Ldap\Sync\Consumer\ReconcilingChangeApplier;
use FreeDSx\Ldap\Sync\Consumer\ReplicaConsumer;
use FreeDSx\Ldap\Sync\Consumer\ReplicaMoves;
use FreeDSx\Ldap\Sync\Consumer\ReplicaStatusTracker;
use FreeDSx\Ldap\Sync\Consumer\Schema\DataSyncSchema;
use FreeDSx\Ldap\Sync\Consumer\Schema\IndexRebuildingWriter;
use FreeDSx\Ldap\Sync\Consumer\Schema\StoredSchemaApplier;
use FreeDSx\Ldap\Sync\Consumer\SharedConfigApplier;
use FreeDSx\Ldap\Sync\Consumer\SharedConfigReloadTrigger;
use FreeDSx\Ldap\Sync\Consumer\VerbatimStorageApplier;

/**
 * Registers what runs beside the connections: a replica's syncs, its forwarding, and the change journal cleanup.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class BackgroundTaskContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            PeriodicTasks::class => $this->makePeriodicTasks(...),
            LongLivedTasks::class => $this->makeLongLivedTasks(...),
        ];
    }

    /**
     * The journal to sweep, or null when nothing is journaled or the sweeping process could not see it.
     */
    private function sweepableJournal(Container $container): ?ChangeJournalInterface
    {
        $options = $container->get(ServerOptions::class);

        if ($options->getChangeJournalConfig() === null) {
            return null;
        }

        $journal = $container->get(ChangeJournalInterface::class);

        return RetentionSweeper::isSweepable(
            $journal,
            $options->getRunnerConfig()->sharesProcess(),
        )
            ? $journal
            : null;
    }

    private function makeRetentionSweeper(Container $container): ?RetentionSweeper
    {
        $journal = $this->sweepableJournal($container);

        if ($journal === null) {
            return null;
        }

        $options = $container->get(ServerOptions::class);

        return new RetentionSweeper(
            $journal,
            $container->get(ReplicationSettingsSourceInterface::class),
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
            $container->get(MetricsRecorderInterface::class),
        );
    }

    private function makePeriodicTasks(Container $container): PeriodicTasks
    {
        if ($this->sweepableJournal($container) === null) {
            return new PeriodicTasks();
        }

        return new PeriodicTasks([
            new PeriodicTask(
                RetentionSweeper::TASK_NAME,
                RetentionSweeper::DEFAULT_INTERVAL_SECONDS,
                function () use ($container): void {
                    $this->makeRetentionSweeper($container)?->sweep();
                },
            ),
        ]);
    }

    /**
     * The replica's data sync, shared-configuration sync and password-policy forward worker, each built for every start.
     */
    private function makeLongLivedTasks(Container $container): LongLivedTasks
    {
        $options = $container->get(ServerOptions::class);
        $config = $options->getConsumerConfig();
        if ($config === null) {
            return new LongLivedTasks();
        }

        // The runner stops a task that shares its process, while a forked task handles its own shutdown signals.
        $hostManagedShutdown = $options->getRunnerConfig()->sharesProcess();

        // Resolved here since a forked task runs in a child of the process that reloads.
        $reloads = $container->get(ProcessRuntimeInterface::class)->reloadRequester();

        return new LongLivedTasks([
            new LongLivedTask(
                LdapReplica::TASK_NAME,
                fn(): LdapReplica => $this->makeReplicaDaemon(
                    $container,
                    $config,
                    $hostManagedShutdown,
                ),
            ),
            new LongLivedTask(
                LdapReplica::SHARED_CONFIG_TASK_NAME,
                fn(): LdapReplica => $this->makeSharedConfigDaemon(
                    $container,
                    $config,
                    $hostManagedShutdown,
                    $reloads,
                ),
            ),
            new LongLivedTask(
                PasswordPolicyForwardWorker::TASK_NAME,
                fn(): PasswordPolicyForwardWorker => $this->makeForwardWorker(
                    $container,
                    $config,
                    $hostManagedShutdown,
                ),
            ),
        ]);
    }

    /**
     * @param bool $hostManagedShutdown true in a shared process (the runner calls stop()), false when forked (the child owns its signals)
     */
    private function makeForwardWorker(
        Container $container,
        ConsumerConfig $config,
        bool $hostManagedShutdown,
    ): PasswordPolicyForwardWorker {
        $options = $container->get(ServerOptions::class);
        $events = $this->makeReplicaEventLogger(
            $options,
            $config,
        );
        $primary = new PrimaryConnectionFactory(
            $config,
            $this->makePrimaryBinder(
                $container,
                $config,
                $events,
            ),
            $container->get(SocketRuntimeInterface::class)->streamWaiter(),
        );
        $forwarder = new PasswordPolicyForwarder(
            $container->get(ReplicaPasswordStateStoreInterface::class),
            new LdapClientForwardStateSender($primary),
            $container->get(NamingContextRegistry::class),
            $options->getLogger(),
        );

        $sleeper = $this->makeTaskSleeper($container);

        return new PasswordPolicyForwardWorker(
            $forwarder,
            $this->makeNodePasswordRotator(
                $container,
                $config,
                $primary,
                $events,
            ),
            $sleeper,
            $this->makeBackoffSleeper(
                $config,
                $sleeper,
            ),
            settings: $container->get(ReplicationSettingsSourceInterface::class),
            signals: $hostManagedShutdown
                ? null
                : new PcntlShutdownSignals(),
            events: $events,
        );
    }

    /**
     * @param bool $hostManagedShutdown true in a shared process (the runner calls stop()), false when forked (the child owns its signals)
     */
    private function makeReplicaDaemon(
        Container $container,
        ConsumerConfig $config,
        bool $hostManagedShutdown,
    ): LdapReplica {
        $options = $container->get(ServerOptions::class);
        self::boundReadsByIdleTimeout($config);

        $events = $this->makeReplicaEventLogger(
            $options,
            $config,
        );

        return new LdapReplica(
            connectionFactory: new PrimaryConnectionFactory(
                $config,
                $this->makePrimaryBinder(
                    $container,
                    $config,
                    $events,
                ),
                $container->get(SocketRuntimeInterface::class)->streamWaiter(),
                schema: $container->get(DataSyncSchema::class),
            ),
            consumer: new ReplicaConsumer(
                // Pair reconciliation with forwarding: the store drops forwarded state once the primary's entry replicates back.
                new ReconcilingChangeApplier(
                    new DataSyncCompletionApplier(
                        $this->makeStoredSchemaApplier($container),
                        $container->get(DataSyncReadiness::class),
                        $container->get(DataSyncSchema::class),
                    ),
                    $container->get(ReplicaPasswordStateStoreInterface::class),
                    $container->get(PasswordPolicyResolver::class),
                    $options->getLogger(),
                ),
                // The data sync carries the entries forwarded state is decided by, which the shared configuration's does not.
                new PasswordStateSettlingCheckpoint(
                    $config->getCheckpoint(),
                    $container->get(ReplicaPasswordStateStoreInterface::class),
                    $options->getLogger(),
                ),
                $options->getLogger(),
            ),
            backoff: $this->makeBackoffSleeper(
                $config,
                $this->makeTaskSleeper($container),
            ),
            status: new ReplicaStatusTracker(
                $container->get(MetricsRecorderInterface::class),
                $container->get(MetricsFlushInterface::class),
                $container->get(ClockInterface::class),
            ),
            signals: $hostManagedShutdown
                ? null
                : new PcntlShutdownSignals(),
            events: $events,
        );
    }

    /**
     * Builds the storage services of the data sync again for each schema it adopts.
     */
    private function makeStoredSchemaApplier(Container $container): StoredSchemaApplier
    {
        $movedAside = new MovedAsideEntries();
        $dataSync = $container->get(DataSyncSchema::class);

        return new StoredSchemaApplier(
            $dataSync,
            fn(ResolvedSchema $schema): VerbatimStorageApplier => $this->makeStorageApplier(
                $container->get(ContainerReloadFactory::class)->rebuild(
                    $container->get(ServerOptions::class),
                    [ResolvedSchema::class => $schema] + $container->get(OpenedStorage::class)->instances(),
                ),
                $movedAside,
                $dataSync,
            ),
        );
    }

    private function makeStorageApplier(
        Container $container,
        MovedAsideEntries $movedAside,
        DataSyncSchema $schema,
    ): VerbatimStorageApplier {
        $options = $container->get(ServerOptions::class);

        return new VerbatimStorageApplier(
            $container->get(ListEntryInterface::class),
            $container->get(WriteEntryInterface::class),
            $container->get(ReadEntryInterface::class),
            $container->get(CurrentSchemaTransaction::class),
            new ReplicaMoves(
                $container->get(ReadEntryInterface::class),
                $container->get(ListEntryInterface::class),
                new IndexRebuildingWriter(
                    $container->get(WriteEntryInterface::class),
                    $schema,
                ),
                $container->get(NamingContextRegistry::class),
                $container->get(AttributeTypeSpelling::class),
                $movedAside,
            ),
            $container->get(DeferredLinksInterface::class),
            new LinkedValueFilter(
                $container->get(LinkedAttributes::class),
                $container->get(ServerOwnedLinkTargets::class),
                $options->getLogger(),
            ),
            $container->get(NamingContextRegistry::class),
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    /**
     * The replica's sync of cn=shared, on a connection of its own that a failing data sync does not hold up.
     *
     * @param bool $hostManagedShutdown true in a shared process, false when forked (as for the data sync)
     * @param ReloadRequesterInterface $reloads Asks the server to adopt the sections the sync stores.
     */
    private function makeSharedConfigDaemon(
        Container $container,
        ConsumerConfig $config,
        bool $hostManagedShutdown,
        ReloadRequesterInterface $reloads,
    ): LdapReplica {
        $options = $container->get(ServerOptions::class);
        self::boundReadsByIdleTimeout($config);

        $events = $this->makeReplicaEventLogger(
            $options,
            $config,
        )->withContext([EventContext::BASE_DN => ConfigDn::Shared->value]);

        return new LdapReplica(
            connectionFactory: PrimaryConnectionFactory::forSharedConfiguration(
                $config,
                $this->makePrimaryBinder(
                    $container,
                    $config,
                    $events,
                ),
                $container->get(SocketRuntimeInterface::class)->streamWaiter(),
            ),
            consumer: new ReplicaConsumer(
                new SharedConfigReloadTrigger(
                    new SharedConfigApplier(
                        $container->get(ListEntryInterface::class),
                        $container->get(WriteEntryInterface::class),
                        $container->get(ReadEntryInterface::class),
                        $container->get(TransactionalWriteInterface::class),
                        $container->get(DeferredLinksInterface::class),
                        $container->get(SchemaFingerprintRecorder::class),
                    ),
                    $container->get(ConfigSections::class),
                    $reloads,
                    $container->get(SharedSyncState::class),
                ),
                $container->get(SharedSyncState::class),
                $options->getLogger(),
            ),
            backoff: $this->makeBackoffSleeper(
                $config,
                $this->makeTaskSleeper($container),
            ),
            status: new ReplicaStatusTracker(
                $container->get(MetricsRecorderInterface::class),
                $container->get(MetricsFlushInterface::class),
                $container->get(ClockInterface::class),
                ReplicaSession::Shared,
            ),
            signals: $hostManagedShutdown
                ? null
                : new PcntlShutdownSignals(),
            events: $events,
        );
    }

    /**
     * A listen blocks in its read, which the idle timeout bounds so a primary that goes silent is noticed.
     */
    private static function boundReadsByIdleTimeout(ConsumerConfig $config): void
    {
        $idleTimeout = $config->getIdleTimeout();
        $config->getPrimary()
            ->setTimeoutRead($idleTimeout > 0 ? $idleTimeout : -1);
    }

    /**
     * Every event a replica daemon records names the primary it works against.
     */
    private function makeReplicaEventLogger(
        ServerOptions $options,
        ConsumerConfig $config,
    ): EventLogger {
        return (new EventLogger(
            $options->getLogger(),
            $options->getEventLogPolicy(),
        ))->withContext([EventContext::PRIMARY => PrimaryConnectionFactory::addressOf($config->getPrimary())]);
    }

    private function makePrimaryBinder(
        Container $container,
        ConsumerConfig $config,
        EventLogger $events,
    ): PrimaryBinder {
        return new PrimaryBinder(
            $config->getBind(),
            RotatableBind::from(
                $config->getBind(),
                $container->get(OwnNode::class),
            ),
            $container->get(NodeNonceStore::class),
            $events,
        );
    }

    private function makeNodePasswordRotator(
        Container $container,
        ConsumerConfig $config,
        PrimaryConnectionFactory $primary,
        EventLogger $events,
    ): NodePasswordRotator {
        return new NodePasswordRotator(
            new RotationRequest(
                $container->get(ReadEntryInterface::class),
                $container->get(OwnNode::class),
            ),
            RotatableBind::from(
                $config->getBind(),
                $container->get(OwnNode::class),
            ),
            new UpstreamProtection($config),
            $container->get(NodeNonceStore::class),
            $primary->withReadTimeout(NodePasswordRotator::READ_TIMEOUT_SECONDS),
            $container->get(ClockInterface::class),
            $events,
        );
    }

    /**
     * A fresh backoff sleeper over the configured policy, since each daemon tracks its own delay.
     */
    private function makeBackoffSleeper(
        ConsumerConfig $config,
        StoppableSleeperInterface $sleeper,
    ): BackoffSleeper {
        return new BackoffSleeper(
            $config->getReconnectBackoff(),
            $sleeper,
        );
    }

    /**
     * A sleeper of the task's own, since stopping the task must wake only its sleeps and not a request's.
     */
    private function makeTaskSleeper(Container $container): StoppableSleeperInterface
    {
        return $container->get(RuntimeInterface::class)->stoppableSleeper();
    }
}
