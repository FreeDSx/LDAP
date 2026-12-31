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
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateMappingGuard;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\SerializedEntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads\CommittedReadsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaAdoptionInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorderInterface;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\Backend\Write\WriterStanding;
use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationSettingsSourceInterface;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleKind;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AdministratorEntryGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AdministratorGroupMembers;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleKind;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\StoredLimitRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\OwnNode;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\OwnNodeInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicyInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\DefaultPolicySource;
use FreeDSx\Ldap\Server\Configuration\Directory\Policy\SharedPolicyGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\ServerOwnedEntryRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\SharedEntryRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\StoredSettingsGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\InitialSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaAssembly;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaFingerprintRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\SchemaKind;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\ServedSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemaGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Schema\StoredSchemas;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AuthSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ReplicationSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\InitialEntryInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\InitialEntryKindInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\ManagerEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SaslEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SchemasEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SectionSeededEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SystemPolicyEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ReplicaDirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredReplicationSettings;
use FreeDSx\Ldap\Server\Configuration\ReloadCoordinator;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparation;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\Initialization\Requirement\CompleteSharedConfigRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\NamingContextDeclarationRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\PasswordHashingRequirement;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\NamingContext\NamingContextKeyInitializer;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use FreeDSx\Ldap\Sync\Consumer\Readiness\SyncStateInitializer;

/**
 * Registers the settings kept in the directory, what guards them, and what first stores them.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class ConfigurationContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            StoredAccessSettings::class => static fn(Container $c): StoredAccessSettings => new StoredAccessSettings(
                $c->get(ReadEntryInterface::class),
                $c->get(CommittedReadsInterface::class),
                $c->get(AccessSection::class),
                $c->get(StoredAccessRules::class),
                $c->get(ServerOptions::class)->getReplicationConfig()->isConsumer()
                    ? $c->get(SharedSyncState::class)
                    : null,
            ),
            StoredAccessRules::class => static fn(Container $c): StoredAccessRules => new StoredAccessRules(
                $c->get(ListEntryInterface::class),
            ),
            StoredLimitRules::class => static fn(Container $c): StoredLimitRules => new StoredLimitRules(
                $c->get(ListEntryInterface::class),
            ),
            SharedEntryRules::class => static fn(Container $c): SharedEntryRules => new SharedEntryRules(
                new NodeRegistrations($c->get(ServerOptions::class)->getReplicationConfig()->getId()),
                accessRules: $c->get(AccessRuleRegistrations::class),
                limitRules: $c->get(LimitRuleRegistrations::class),
            ),
            AccessRuleRegistrations::class => static fn(Container $c): AccessRuleRegistrations
                => new AccessRuleRegistrations(self::enforcedSchema($c)),
            LimitRuleRegistrations::class => static fn(Container $c): LimitRuleRegistrations
                => new LimitRuleRegistrations(self::enforcedSchema($c)),
            SharedPolicyGuard::class => static fn(Container $c): SharedPolicyGuard => new SharedPolicyGuard(
                $c->get(ReadEntryInterface::class),
                $c->get(ListEntryInterface::class),
                $c->get(RowLockableInterface::class),
            ),
            AdministratorEntryGuard::class => static fn(Container $c): AdministratorEntryGuard
                => new AdministratorEntryGuard(
                    $c->get(ReadEntryInterface::class),
                    $c->get(AccessSection::class),
                    $c->get(AttributeTypeSpelling::class),
                    $c->get(WriterStanding::class),
                    $c->get(AdministratorGroupMembers::class),
                ),
            AdministratorGroupMembers::class => static fn(Container $c): AdministratorGroupMembers
                => new AdministratorGroupMembers(
                    $c->get(ReadEntryInterface::class),
                    $c->get(Schema::class),
                    $c->get(AttributeTypeSpelling::class),
                ),
            StoredSettingsGuard::class => static fn(Container $c): StoredSettingsGuard => new StoredSettingsGuard(
                $c->get(SharedEntryRules::class),
                $c->get(SharedPolicyGuard::class),
                $c->get(AdministratorEntryGuard::class),
                $c->get(StoredSchemaGuard::class),
            ),
            StoredSchemaGuard::class => static fn(Container $c): StoredSchemaGuard => new StoredSchemaGuard(
                $c->get(StoredSchemas::class),
                $c->get(SchemaAssembly::class),
                $c->get(SchemaAdoptionInterface::class),
            ),
            ServerOwnedEntryRules::class => static fn(Container $c): ServerOwnedEntryRules
                => new ServerOwnedEntryRules(
                    $c->get(SeededEntries::class),
                    $c->get(SharedEntryRules::class),
                    $c->get(SharedPolicyGuard::class),
                    $c->get(NodeBindMechanismGuard::class),
                    $c->get(CertificateMappingGuard::class),
                ),
            CertificateMappingGuard::class => static fn(Container $c): CertificateMappingGuard
                => new CertificateMappingGuard($c->get(Schema::class)),
            NodeBindMechanismGuard::class => static fn(Container $c): NodeBindMechanismGuard
                => new NodeBindMechanismGuard($c->get(ListEntryInterface::class)),
            NodeBindMechanismRecorder::class => static fn(Container $c): NodeBindMechanismRecorder
                => new NodeBindMechanismRecorder($c->get(WriteOperationDispatcher::class)),
            NodeIdentities::class => static fn(Container $c): NodeIdentities => new NodeIdentities(
                $c->get(ReadEntryInterface::class),
                $c->get(CredentialHashFloor::class),
                $c->get(AccountStateEvaluator::class),
            ),
            OwnNode::class => static fn(Container $c): OwnNode => new OwnNode(
                $c->get(ServerOptions::class)->getReplicationConfig()->getId(),
                $c->get(AttributeTypeSpelling::class),
            ),
            ConfigContextBuilder::class => static fn(Container $c): ConfigContextBuilder => new ConfigContextBuilder(
                !$c->get(ServerOptions::class)->getReplicationConfig()->isConsumer(),
            ),
            ConfigSections::class => static fn(Container $c): ConfigSections => new ConfigSections([
                new LimitsSection(),
                new AuthSection($c->get(ListenerProtection::class)),
                new PasswordSection(),
                $c->get(ReplicationSection::class),
                $c->get(AccessSection::class),
            ]),
            AccessSection::class => static fn(): AccessSection => new AccessSection(),
            ReplicationSection::class => static fn(): ReplicationSection => new ReplicationSection(),
            ReplicationSettingsSourceInterface::class => static fn(Container $c): StoredReplicationSettings
                => new StoredReplicationSettings(
                    $c->get(ReadEntryInterface::class),
                    $c->get(ReplicationSection::class),
                    $c->get(ServedSettings::class)->replication,
                ),
            SeededEntries::class => $this->makeSeededEntries(...),
            DirectorySettings::class => static fn(Container $c): DirectorySettings => new DirectorySettings(
                $c->get(ReadEntryInterface::class),
                $c->get(ConfigSections::class),
                $c->get(StoredAccessRules::class),
                $c->get(StoredLimitRules::class),
                $c->get(ServedSchemas::class),
            ),
            DirectorySettingsInterface::class => $this->makeDirectorySettings(...),
            ReloadCoordinator::class => static fn(Container $c): ReloadCoordinator => new ReloadCoordinator(
                $c->get(DirectorySettingsInterface::class),
                $c->get(AttributeTypeSpelling::class),
            ),
            // A container built to serve is given the stored settings instead.
            ServedSettings::class => static fn(Container $c): ServedSettings => ServedSettings::ofOptions(
                $c->get(ServerOptions::class),
            ),
            AuthSettings::class => static fn(Container $c): AuthSettings => $c->get(ServedSettings::class)->auth,
            ConfigEntryWriter::class => $this->makeConfigEntryWriter(...),
            ConfigContextInitializer::class => $this->makeConfigContextInitializer(...),
            DefaultPolicyInitializer::class => $this->makeDefaultPolicyInitializer(...),
            SeededEntryInitializer::class => $this->makeSeededEntryInitializer(...),
            OwnNodeInitializer::class => $this->makeOwnNodeInitializer(...),
            DirectoryPreparationInterface::class => $this->makeDirectoryPreparation(...),
        ];
    }

    private static function enforcedSchema(Container $container): ?Schema
    {
        return $container->get(ServerOptions::class)->getSchemaValidationMode() === SchemaValidationMode::Strict
            ? $container->get(Schema::class)
            : null;
    }

    /**
     * A replica seeds nothing it syncs.
     */
    private function makeSeededEntries(Container $container): SeededEntries
    {
        $isConsumer = $container->get(ServerOptions::class)->getReplicationConfig()->isConsumer();
        $shared = $isConsumer
            ? []
            : array_map(
                static fn(ConfigSectionInterface $section): SeededEntryInterface => new SectionSeededEntry($section),
                $container->get(ConfigSections::class)->all(),
            );

        if (!$isConsumer) {
            $shared[] = new SaslEntry();
            $shared[] = new SchemasEntry();
        }

        return new SeededEntries([
            ...$shared,
            SystemPolicyEntry::forManager(),
            SystemPolicyEntry::forNodes(),
            new ManagerEntry(),
        ]);
    }

    /**
     * A replica reads the sections its provider sends, where every other server reads the ones it seeds.
     */
    private function makeDirectorySettings(Container $container): DirectorySettingsInterface
    {
        if (!$container->get(ServerOptions::class)->getReplicationConfig()->isConsumer()) {
            return $container->get(DirectorySettings::class);
        }

        return new ReplicaDirectorySettings(
            $container->get(ReadEntryInterface::class),
            $container->get(ConfigSections::class),
            $container->get(SharedSyncState::class),
            $container->get(StoredAccessRules::class),
            $container->get(StoredLimitRules::class),
            $container->get(ServedSchemas::class),
        );
    }

    /**
     * The writer the server builds its own entries with at startup, before any worker's coroutine exists.
     */
    private function makeConfigEntryWriter(Container $container): ConfigEntryWriter
    {
        $writes = $container->get(WriteEntryInterface::class);
        $locks = $container->get(RowLockableInterface::class);

        // Startup has no concurrent writes to serialise, so skip the serializer, which a worker's coroutine drives.
        return new ConfigEntryWriter(
            $writes instanceof SerializedEntryWriter
                ? $container->get(EntryWriter::class)
                : $writes,
            $container->get(ReadEntryInterface::class),
            $this->startupTransaction($container),
            $locks instanceof SerializedEntryWriter
                ? $container->get(EntryWriter::class)
                : $locks,
            $container->get(ChangeRecorderInterface::class),
        );
    }

    private function startupTransaction(Container $container): TransactionalWriteInterface
    {
        $transaction = $container->get(TransactionalWriteInterface::class);

        return $transaction instanceof SerializedEntryWriter
            ? $container->get(PdoConnection::class)
            : $transaction;
    }

    private function makeConfigContextInitializer(Container $container): ConfigContextInitializer
    {
        return new ConfigContextInitializer(
            $container->get(ConfigContextBuilder::class),
            $container->get(ConfigEntryWriter::class),
            $container->get(ReadEntryInterface::class),
        );
    }

    private function makeDefaultPolicyInitializer(Container $container): DefaultPolicyInitializer
    {
        $options = $container->get(ServerOptions::class);

        return new DefaultPolicyInitializer(
            $container->get(ConfigEntryWriter::class),
            $container->get(ReadEntryInterface::class),
            $options->getInitialSettings()->getPasswordPolicy(),
            $container->get(DefaultPolicySource::class),
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    /**
     * A replica only ever gets its schemas from the provider.
     */
    private function makeSchemaInitializer(Container $container): SchemaFingerprintInitializer
    {
        $stored = $container->get(StoredSchemas::class);
        $options = $container->get(ServerOptions::class);
        $storesNone = $options->getReplicationConfig()->isConsumer()
            || $options->getInitialSettings()->getSchemas() === [];

        return new SchemaFingerprintInitializer(
            $container->get(SchemaFingerprintRecorder::class),
            $stored,
            $this->startupTransaction($container),
            $storesNone
                ? null
                : $this->makeInitialEntryInitializer(
                    $container,
                    new SchemaKind(
                        $stored,
                        $container->get(InitialSchemas::class),
                    ),
                ),
        );
    }

    private function makeAccessRuleInitializer(Container $container): InitialEntryInitializer
    {
        return $this->makeInitialEntryInitializer(
            $container,
            new AccessRuleKind(
                $container->get(StoredAccessRules::class),
                $container->get(AccessRuleRegistrations::class),
                $container->get(ServerOptions::class)
                    ->getInitialSettings()
                    ->getAccess()
                    ->getRules(),
            ),
        );
    }

    private function makeLimitRuleInitializer(Container $container): InitialEntryInitializer
    {
        return $this->makeInitialEntryInitializer(
            $container,
            new LimitRuleKind(
                $container->get(StoredLimitRules::class),
                $container->get(LimitRuleRegistrations::class),
                $container->get(ServerOptions::class)
                    ->getInitialSettings()
                    ->getSearchLimits()
                    ->getRules(),
            ),
        );
    }

    private function makeInitialEntryInitializer(
        Container $container,
        InitialEntryKindInterface $kind,
    ): InitialEntryInitializer {
        $options = $container->get(ServerOptions::class);

        return new InitialEntryInitializer(
            $container->get(ConfigEntryWriter::class),
            $container->get(ReadEntryInterface::class),
            $kind,
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    private function makeSeededEntryInitializer(Container $container): SeededEntryInitializer
    {
        $options = $container->get(ServerOptions::class);

        return new SeededEntryInitializer(
            $container->get(ConfigEntryWriter::class),
            $container->get(ReadEntryInterface::class),
            $container->get(SeededEntries::class)->all(),
            $options,
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    private function makeOwnNodeInitializer(Container $container): OwnNodeInitializer
    {
        $options = $container->get(ServerOptions::class);

        return new OwnNodeInitializer(
            $container->get(ConfigEntryWriter::class),
            $container->get(ReadEntryInterface::class),
            $options->getReplicationConfig(),
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    /**
     * The server-owned trees are built only when serving, as an offline seed or replay must not rewrite them.
     */
    private function makeDirectoryPreparation(Container $container): DirectoryPreparation
    {
        $options = $container->get(ServerOptions::class);

        return new DirectoryPreparation(
            [
                new NamingContextDeclarationRequirement(
                    $options->getDatabaseConfig()->getNamingContexts(),
                    $container->get(AttributeTypeSpelling::class),
                    $container->get(NamingContextRegistry::class),
                ),
            ],
            [new PasswordHashingRequirement($options->getPasswordConfig()->getStorage())],
            [new NamingContextKeyInitializer($container->get(NamingContextKeyStoreInterface::class))],
            [
                // Ahead of anything that writes to a copy a replica may later resume syncing.
                $container->get(SyncStateInitializer::class),
                $container->get(ConfigContextInitializer::class),
                // Ahead of the settings that name it as the default, and never on a replica, which syncs both.
                ...($options->getReplicationConfig()->isConsumer()
                    ? []
                    : [$container->get(DefaultPolicyInitializer::class)]),
                $container->get(SeededEntryInitializer::class),
                $this->makeSchemaInitializer($container),
                // A replica only ever gets its rules from the provider.
                ...($options->getReplicationConfig()->isConsumer()
                    ? []
                    : [
                        $this->makeAccessRuleInitializer($container),
                        $this->makeLimitRuleInitializer($container),
                    ]),
                $container->get(OwnNodeInitializer::class),
            ],
            [new CompleteSharedConfigRequirement($container->get(ServedSettings::class)->adoption)],
            $container->get(StartupTaskRunnerInterface::class),
        );
    }
}
