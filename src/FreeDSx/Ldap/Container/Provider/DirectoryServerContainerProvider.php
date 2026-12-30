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

namespace FreeDSx\Ldap\Container\Provider;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\CarriedServices;
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Container\OfflineWrites;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Protocol\Factory\ServerProtocolHandlerFactory;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\Schema\Matching\Comparator\BitMaskComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseExactComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\IntegerComparator;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Schema\Validation\Check\AllowedAttributesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\AttributeSyntaxCheck;
use FreeDSx\Ldap\Schema\Validation\Check\DefinedAttributeTypesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\DefinedObjectClassesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\DistinctDescriptionsCheck;
use FreeDSx\Ldap\Schema\Validation\Check\EquivalentValuesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\NamingAttributesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\NoUserModificationCheck;
use FreeDSx\Ldap\Schema\Validation\Check\RdnSyntaxCheck;
use FreeDSx\Ldap\Schema\Validation\Check\RequiredAttributesCheck;
use FreeDSx\Ldap\Schema\Validation\Check\SchemaCheckInterface;
use FreeDSx\Ldap\Schema\Validation\Check\SingleValueCheck;
use FreeDSx\Ldap\Schema\Validation\Check\StructuralClassChangeCheck;
use FreeDSx\Ldap\Schema\Validation\Check\StructuralClassCheck;
use FreeDSx\Ldap\Schema\Validation\Check\ValueLimitCheck;
use FreeDSx\Ldap\Schema\Validation\Check\ValueSizeCheck;
use FreeDSx\Ldap\Schema\Validation\SchemaValidator;
use FreeDSx\Ldap\Schema\Validation\Syntax\AttributeSyntaxResolver;
use FreeDSx\Ldap\Schema\Validation\ValueSizeLimits;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessControlReloader;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicyFactory;
use FreeDSx\Ldap\Server\AccessControl\Policy\AclRuleNames;
use FreeDSx\Ldap\Server\AccessControl\Policy\ConfidentialAttributeAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Withheld\WithheldAttributePolicy;
use FreeDSx\Ldap\Server\AccessControl\Policy\PrivilegedBypassAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReservedContextAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\Stored\StoredAccessPolicy;
use FreeDSx\Ldap\Server\AccessControl\Subject\InstalledAdministratorsSubjectMatcher;
use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryIndexShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeapReading;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\PendingLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\SerializedEntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads\CommittedReadsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DeferredLinksInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\UndefinedAttributeTypes;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\AliasResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Link\BacklinkReader;
use FreeDSx\Ldap\Server\Backend\Storage\Link\GroupMembership;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Export\DirectoryDumper;
use FreeDSx\Ldap\Server\Backend\Write\Replay\WriteRequestReplayer;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\CompareEvaluator;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\AssertionPreconditions;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\EntryValueSelector;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\FilterPlanner;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\ItemRules;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluator;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\SubtreeEnumerator;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorder;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\UnrecordedChanges;
use FreeDSx\Ldap\Server\Backend\Write\Operation\AddedLinkGuard;
use FreeDSx\Ldap\Server\Backend\Write\Operation\LinkTargetVisibility;
use FreeDSx\Ldap\Server\Backend\Write\Operation\LockedEntryAccess;
use FreeDSx\Ldap\Server\Backend\Write\Operation\ReferenceGuard;
use FreeDSx\Ldap\Server\Backend\Write\Operation\StoredPasswordGuard;
use FreeDSx\Ldap\Server\Backend\Write\Operation\TransactionalEntryWrite;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\SubtreeMoveRecorder;
use FreeDSx\Ldap\Server\Backend\Write\Operation\AddEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\Command\AddCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\ComputeUpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\DeleteCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\DeleteSubtreeCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\MoveCommand;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Operation\ComputeUpdateHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\DeleteEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\DeleteSubtreeHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\SubtreeDelete\SubtreeChunkRemover;
use FreeDSx\Ldap\Server\Backend\Write\Operation\EntryMutation;
use FreeDSx\Ldap\Server\Backend\Write\Operation\EntryPlacementGuard;
use FreeDSx\Ldap\Server\Backend\Write\Operation\PasswordDeleteResolver;
use FreeDSx\Ldap\Server\Backend\Write\Operation\PasswordStorageEncoder;
use FreeDSx\Ldap\Server\Backend\Write\Operation\StoredPassword;
use FreeDSx\Ldap\Server\Backend\Write\Operation\MoveEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\Operation\Linked\LinkedChangeReplay;
use FreeDSx\Ldap\Server\Backend\Write\Operation\Linked\LinkedChanges;
use FreeDSx\Ldap\Server\Backend\Write\Operation\UpdateEntryHandler;
use FreeDSx\Ldap\Server\Backend\Write\Schema\EntrySizeLimit;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolationGate;
use FreeDSx\Ldap\Server\Subentry\SubentryPlacementGuard;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionSweeper;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation\RdnAttributeValues;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation\WriteEntryOperationHandler;
use FreeDSx\Ldap\Server\Backend\Write\OperationalAttributeGenerator;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchStreamBuilder;
use FreeDSx\Ldap\Server\Backend\Storage\Search\StorageListOptionsFactory;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\StorageReadBackend;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BackoffSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationSettingsSourceInterface;
use FreeDSx\Ldap\Server\Config\Replication\UpstreamProtection;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\ListenerProtection;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\CredentialHashFloor;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateMappingGuard;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverChain;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\DnBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageSelector;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageServices;
use FreeDSx\Ldap\Server\Initialization\Advisory\CleartextBindAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\CleartextPasswordStorageAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\CredentialHashFloorAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\SqliteHeapLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\UnsatisfiableConfidentialityAdvisory;
use FreeDSx\Ldap\Server\Initialization\Advisory\UnsatisfiableReplicationConfidentialityAdvisory;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparation;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\Initialization\Requirement\CompleteSharedConfigRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\InMemoryIndexesRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ManagerPasswordRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\PasswordHashingRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaCheckpointRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaNodeBindRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaStorageRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\NamingContextDeclarationRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaSyncBaseRequirement;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaUpstreamConfidentialityRequirement;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\Initialization\ConfigurationChecks;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayedPasswordResetHandler;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayWriteHandler;
use FreeDSx\Ldap\Server\Backend\Write\WriteOperationDispatcher;
use FreeDSx\Ldap\Server\Backend\Write\WriterStanding;
use FreeDSx\Ldap\Server\Backend\Write\Routing\ReservedContextWriteGuard;
use FreeDSx\Ldap\Server\Backend\Write\Routing\WriteCommandFactory;
use FreeDSx\Ldap\Server\Backend\Write\Routing\WriteRequestRouter;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleKind;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleRegistrations;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\ManagerEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AdministratorEntryGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AdministratorGroupMembers;
use FreeDSx\Ldap\Server\Configuration\Directory\Limit\LimitRuleEntry;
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
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ReplicaDirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SaslEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SectionSeededEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettingsReader;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AuthSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSectionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\PasswordSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ReplicationSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredReplicationSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\LimitsSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SystemPolicyEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\ServerOwnedEntryRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\SharedEntryRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Rules\StoredSettingsGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleInitializer;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleKindInterface;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\NamingContext\NamingContextKeyInitializer;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsFlushInterface;
use FreeDSx\Ldap\Server\Logging\OperationAuditor;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AssertionEvaluator;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlMiddleware;
use FreeDSx\Ldap\Server\Middleware\Outcome\OperationAuditMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareChain;
use FreeDSx\Ldap\Server\Middleware\Request\AttributeTypeCanonicalizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Gate\ReadOnlyMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\RequestValidationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\TargetDnSyntaxMiddleware;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\LdapClientForwardStateSender;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\PasswordPolicyForwarder;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\PasswordPolicyForwardWorker;
use FreeDSx\Ldap\Server\PasswordModify\PasswordModifyRequestReader;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetLookup;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordChangeRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTasks;
use FreeDSx\Ldap\Server\System\Process\Signals\PcntlShutdownSignals;
use FreeDSx\Ldap\Server\ServerProtocolFactory;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\ProcessTraits;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\RuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\SocketRuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\StorageRuntimeInterface;
use FreeDSx\Ldap\Ldif\LdifParser;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\PrimaryBinder;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\RotatableBind;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonceStore;
use FreeDSx\Ldap\Sync\Consumer\Credential\Rotation\NodePasswordRotator;
use FreeDSx\Ldap\Sync\Consumer\Credential\Rotation\RotationRequest;
use FreeDSx\Ldap\Sync\Consumer\LdapReplica;
use FreeDSx\Ldap\Sync\Consumer\LinkedValueFilter;
use FreeDSx\Ldap\Sync\Consumer\PasswordStateSettlingCheckpoint;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncCompletionApplier;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use FreeDSx\Ldap\Sync\Consumer\Readiness\SyncStateInitializer;
use FreeDSx\Ldap\Sync\Consumer\ReconcilingChangeApplier;
use FreeDSx\Ldap\Sync\Consumer\ReplicaConsumer;
use FreeDSx\Ldap\Sync\Consumer\ReplicaMoves;
use FreeDSx\Ldap\Sync\Consumer\ReplicaStatusTracker;
use FreeDSx\Ldap\Sync\Consumer\SharedConfigApplier;
use FreeDSx\Ldap\Sync\Consumer\SharedConfigReloadTrigger;
use FreeDSx\Ldap\Sync\Consumer\VerbatimStorageApplier;
use Psr\Log\NullLogger;

/**
 * Registers the local-directory services.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class DirectoryServerContainerProvider implements ContainerProviderInterface
{
    public function factories(): array
    {
        return [
            HeldRequestSize::class => $this->makeHeldRequestSize(...),
            // A reloader may change these options in place after the schema is read.
            ResolvedSchema::class => static fn(Container $c): ResolvedSchema => new ResolvedSchema(
                $c->get(ServerOptions::class)->getSchema(),
                $c->get(ServerOptions::class)->getSchemaConfig()->getChangedAt(),
            ),
            Schema::class => static fn(Container $c): Schema => $c->get(ResolvedSchema::class)->schema,
            AttributeTypeSpelling::class => static fn(Container $c): AttributeTypeSpelling => new AttributeTypeSpelling(
                $c->get(Schema::class),
            ),
            ValueSizeLimits::class => static fn(Container $c): ValueSizeLimits => new ValueSizeLimits(
                $c->get(Schema::class),
                $c->get(ServedSettings::class)->entryLimits->getMaxValueBytes(),
            ),
            AclRuleNames::class => static fn(Container $c): AclRuleNames => new AclRuleNames(
                $c->get(Schema::class),
                $c->get(AttributeTypeSpelling::class),
            ),
            AccessPolicyFactory::class => static fn(): AccessPolicyFactory => new AccessPolicyFactory(),
            ReloadableAccessControl::class => $this->makeReloadableAccessControl(...),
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
            FollowedConfigurationInterface::class => static fn(Container $c): FollowedConfigurationInterface
                => new AccessControlReloader(
                    $c->get(ReloadableAccessControl::class),
                    $c->get(AccessPolicyFactory::class),
                    $c->get(StoredAccessSettings::class),
                    $c->get(Schema::class),
                    $c->get(ServedSettings::class),
                ),
            AccessControlInterface::class => $this->makeAccessControl(...),
            ProxyGrant::class => static fn(Container $c): ProxyGrant => new ProxyGrant(
                $c->get(AccessControlInterface::class),
                new ManagerElevation(),
            ),
            BindNameResolverInterface::class => $this->makeIdentityResolverChain(...),
            CredentialPolicyEvaluator::class => $this->makeCredentialPolicyEvaluator(...),
            NodeCredentialPolicies::class => $this->makeNodeCredentialPolicies(...),
            FilterEvaluatorInterface::class => $this->makeFilterEvaluator(...),
            AssertionPreconditions::class => $this->makeAssertionPreconditions(...),
            UndefinedAttributeTypes::class => $this->makeUndefinedAttributeTypes(...),
            ItemRules::class => $this->makeItemRules(...),
            EntryValueSelector::class => $this->makeEntryValueSelector(...),
            FilterPlanner::class => $this->makeFilterPlanner(...),
            DerivedResolver::class => $this->makeDerivedResolver(...),
            BacklinkReader::class => $this->makeBacklinkReader(...),
            SchemaValidator::class => $this->buildSchemaValidator(...),
            AttributeSyntaxResolver::class => $this->makeAttributeSyntaxResolver(...),
            EqualityComparatorResolver::class => $this->makeEqualityComparatorResolver(...),
            DirectoryDumper::class => $this->makeDirectoryDumper(...),
            OperationalAttributeGenerator::class => $this->makeOperationalAttributeGenerator(...),
            SearchStreamBuilder::class => $this->makeSearchStreamBuilder(...),
            LdapImporter::class => $this->makeLdapImporter(...),
            OfflineWrites::class => $this->makeOfflineWrites(...),
            LdifParser::class => static fn(): LdifParser => new LdifParser(),
            NamingContextRegistry::class => $this->makeNamingContextRegistry(...),
            ReservedContextWriteGuard::class => static fn(Container $c): ReservedContextWriteGuard
                => new ReservedContextWriteGuard(
                    $c->get(NamingContextRegistry::class),
                    $c->get(SeededEntries::class),
                    $c->get(SharedEntryRules::class),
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
            NodeNonceStore::class => static fn(Container $c): NodeNonceStore => new NodeNonceStore(
                $c->get(ReadEntryInterface::class),
                $c->get(WriteEntryInterface::class),
                $c->get(TransactionalWriteInterface::class),
                $c->get(RowLockableInterface::class),
            ),
            WriteCommandFactory::class => static fn(Container $c): WriteCommandFactory => new WriteCommandFactory(
                reservedContexts: $c->get(ReservedContextWriteGuard::class),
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
            ListenerProtection::class => static fn(Container $c): ListenerProtection => new ListenerProtection(
                $c->get(ServerOptions::class)->getNetworkConfig(),
                extension_loaded('openssl'),
            ),
            DirectorySettings::class => static fn(Container $c): DirectorySettings => new DirectorySettings(
                $c->get(ReadEntryInterface::class),
                $c->get(ConfigSections::class),
                $c->get(StoredAccessRules::class),
                $c->get(StoredLimitRules::class),
            ),
            DirectorySettingsInterface::class => $this->makeDirectorySettings(...),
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
            DataSyncMarker::class => static fn(Container $c): DataSyncMarker => new DataSyncMarker(
                $c->get(ReadEntryInterface::class),
                $c->get(WriteEntryInterface::class),
            ),
            DataSyncReadiness::class => $this->makeDataSyncReadiness(...),
            SharedSyncState::class => static fn(Container $c): SharedSyncState => new SharedSyncState(
                $c->get(ReadEntryInterface::class),
                $c->get(WriteEntryInterface::class),
            ),
            SyncStateInitializer::class => $this->makeSyncStateInitializer(...),
            EntryLocator::class => static fn(Container $c): EntryLocator => new EntryLocator(
                $c->get(ReadEntryInterface::class),
                $c->get(NamingContextRegistry::class),
            ),
            AliasResolver::class => static fn(Container $c): AliasResolver => new AliasResolver(
                $c->get(ReadEntryInterface::class),
            ),
            SubtreeEnumerator::class => static fn(Container $c): SubtreeEnumerator => new SubtreeEnumerator(
                $c->get(ListEntryInterface::class),
            ),
            SubentryPlacementGuard::class => static fn(Container $c): SubentryPlacementGuard => new SubentryPlacementGuard(
                $c->get(ReadEntryInterface::class),
                $c->get(ListEntryInterface::class),
            ),
            EntrySizeLimit::class => static fn(Container $c): EntrySizeLimit => new EntrySizeLimit(
                $c->get(LinkedAttributes::class),
                $c->get(ServedSettings::class)->entryLimits->getMaxEntryBytes(),
            ),
            SchemaViolationGate::class => static fn(Container $c): SchemaViolationGate => new SchemaViolationGate(
                $c->get(SchemaValidator::class),
                $c->get(LinkedAttributes::class),
                $c->get(Schema::class),
                $c->get(EntrySizeLimit::class),
            ),
            RdnAttributeValues::class => static fn(Container $c): RdnAttributeValues => new RdnAttributeValues(
                $c->get(EqualityComparatorResolver::class),
            ),
            WriteEntryOperationHandler::class => static fn(Container $c): WriteEntryOperationHandler => new WriteEntryOperationHandler(
                $c->get(EqualityComparatorResolver::class),
                $c->get(RdnAttributeValues::class),
            ),
            EntryPlacementGuard::class => static fn(Container $c): EntryPlacementGuard => new EntryPlacementGuard(
                $c->get(ReadEntryInterface::class),
                $c->get(RowLockableInterface::class),
                $c->get(EntryLocator::class),
                $c->get(SubentryPlacementGuard::class),
                $c->get(AliasResolver::class),
                $c->get(NamingContextRegistry::class),
            ),
            StoredPasswordGuard::class => $this->makeStoredPasswordGuard(...),
            WriterStanding::class => $this->makeWriterStanding(...),
            PasswordStorageEncoder::class => static fn(Container $c): PasswordStorageEncoder => new PasswordStorageEncoder(
                $c->get(PasswordStorageServices::class),
                $c->get(PasswordStorageSelector::class),
            ),
            PasswordDeleteResolver::class => static fn(Container $c): PasswordDeleteResolver
                => new PasswordDeleteResolver($c->get(PasswordStorageService::class)),
            StoredPassword::class => static fn(Container $c): StoredPassword => new StoredPassword(
                $c->get(StoredPasswordGuard::class),
                $c->get(PasswordStorageEncoder::class),
                $c->get(PasswordDeleteResolver::class),
                $c->get(CredentialHashFloor::class),
            ),
            EntryMutation::class => static fn(Container $c): EntryMutation => new EntryMutation(
                $c->get(WriteEntryOperationHandler::class),
                $c->get(SchemaViolationGate::class),
                $c->get(OperationalAttributeGenerator::class),
                $c->get(StoredPassword::class),
                $c->get(ServerOwnedEntryRules::class),
                $c->get(EntrySizeLimit::class),
            ),
            LockedEntryAccess::class => $this->makeLockedEntryAccess(...),
            TransactionalEntryWrite::class => $this->makeTransactionalEntryWrite(...),
            ServerOwnedLinkTargets::class => static fn(Container $c): ServerOwnedLinkTargets
                => new ServerOwnedLinkTargets(
                    $c->get(NamingContextRegistry::class),
                    $c->get(LinkedAttributes::class),
                    $c->get(AttributeTypeSpelling::class),
                ),
            LinkTargetVisibility::class => static fn(Container $c): LinkTargetVisibility => new LinkTargetVisibility(
                $c->get(AccessControlInterface::class),
                $c->get(LinkedAttributes::class),
                $c->get(AttributeTypeSpelling::class),
            ),
            AddedLinkGuard::class => static fn(Container $c): AddedLinkGuard => new AddedLinkGuard(
                $c->get(ServerOwnedLinkTargets::class),
                $c->get(NamingContextRegistry::class),
                $c->get(LinkedAttributes::class),
                $c->get(LinkTargetVisibility::class),
            ),
            AddEntryHandler::class => $this->makeAddEntryHandler(...),
            DeleteEntryHandler::class => $this->makeDeleteEntryHandler(...),
            SubtreeChunkRemover::class => $this->makeSubtreeChunkRemover(...),
            DeleteSubtreeHandler::class => $this->makeDeleteSubtreeHandler(...),
            UpdateEntryHandler::class => $this->makeUpdateEntryHandler(...),
            ComputeUpdateHandler::class => $this->makeComputeUpdateHandler(...),
            MoveEntryHandler::class => $this->makeMoveEntryHandler(...),
            WriteOperationDispatcher::class => static fn(Container $c): WriteOperationDispatcher => new WriteOperationDispatcher([
                AddCommand::class => $c->get(AddEntryHandler::class)->handle(...),
                DeleteCommand::class => $c->get(DeleteEntryHandler::class)->handle(...),
                DeleteSubtreeCommand::class => $c->get(DeleteSubtreeHandler::class)->handle(...),
                UpdateCommand::class => $c->get(UpdateEntryHandler::class)->handle(...),
                ComputeUpdateCommand::class => $c->get(ComputeUpdateHandler::class)->handle(...),
                MoveCommand::class => $c->get(MoveEntryHandler::class)->handle(...),
            ]),
            StorageReadBackend::class => $this->makeBackend(...),
            CompareEvaluator::class => $this->makeCompareEvaluator(...),
            GroupMembership::class => $this->makeGroupMembership(...),
            ReadBackendInterface::class => static fn(Container $c): ReadBackendInterface => $c->get(StorageReadBackend::class),
            WriteRequestReplayer::class => $this->makeWriteRequestReplayer(...),
            ReplayedPasswordResetHandler::class => $this->makeReplayedPasswordResetHandler(...),
            ServerProtocolFactory::class => $this->makeServerProtocolFactory(...),
            ServerProtocolFactoryInterface::class => static fn(Container $c): ServerProtocolFactoryInterface => $c->get(ServerProtocolFactory::class),
            ServerProtocolHandlerFactory::class => $this->makeServerProtocolHandlerFactory(...),
            PeriodicTasks::class => $this->makePeriodicTasks(...),
            LongLivedTasks::class => $this->makeLongLivedTasks(...),
            ProcessTraits::class => static fn(Container $c): ProcessTraits => ProcessTraits::ofDirectory(
                $c->get(ServerOptions::class)->getDatabaseConfig()->getStorageConfig(),
                $c->get(WorkerLimits::class),
            ),
            // The listener adds its own checks to these.
            ConfigurationChecks::class => $this->makeConfigurationChecks(...),
            ResettableInterface::class => $this->makeResettable(...),
            CarriedServices::class => $this->makeCarriedServices(...),
            DirectoryPreparationInterface::class => $this->makeDirectoryPreparation(...),
            WorkerLimits::class => static fn(Container $c): WorkerLimits => WorkerLimits::of(
                $c->get(ServerOptions::class)->getRunnerConfig(),
                $c->get(ServerOptions::class)->getDatabaseConfig()->getStorageConfig(),
            ),
        ];
    }

    /**
     * The access policy, wrapped so a privileged token bypasses it and confidential attributes are withheld.
     */
    private function makeAccessControl(Container $container): AccessControlInterface
    {
        $configured = $container->get(ReloadableAccessControl::class);

        $acl = new PrivilegedBypassAccessControl(new ReservedContextAccessControl(
            new ConfidentialAttributeAccessControl(
                $configured,
                new WithheldAttributePolicy(
                    $configured,
                    $container->get(Schema::class),
                ),
            ),
            $container->get(NamingContextRegistry::class),
        ));

        // Both wrappers pass this inward to the access policy.
        $acl->setBackend($container->get(ReadBackendInterface::class));

        return $acl;
    }

    /**
     * The configured resolver behind a DN resolver, which wins whenever the bind name already is a DN.
     */
    private function makeIdentityResolverChain(Container $container): BindNameResolverInterface
    {
        $spelling = $container->get(AttributeTypeSpelling::class);
        $configured = $container->get(ServerOptions::class)->getIdentityResolver();

        return new BindNameResolverChain([
            new DnBindNameResolver($spelling),
            $configured instanceof AttributeSearchBindNameResolver
                ? $configured->spelledBy($spelling)
                : $configured,
        ]);
    }

    /**
     * The access control is resolved first, which hands its group administrators the backend they read members from.
     */
    private function makeCredentialPolicyEvaluator(Container $container): CredentialPolicyEvaluator
    {
        $container->get(AccessControlInterface::class);

        return new CredentialPolicyEvaluator(
            $container->get(ReadBackendInterface::class),
            $container->get(ReloadableAccessControl::class),
            $container->get(AttributeTypeSpelling::class),
            $container->get(ReferenceIntegrityInterface::class),
            $container->get(LinkedAttributes::class),
        );
    }

    private function makeNodeCredentialPolicies(Container $container): NodeCredentialPolicies
    {
        return new NodeCredentialPolicies(
            $container->get(ReadEntryInterface::class),
            $container->get(Schema::class),
            $container->get(AttributeTypeSpelling::class),
        );
    }

    private function makeFilterEvaluator(Container $container): FilterEvaluator
    {
        return new FilterEvaluator(
            $container->get(AssertionPreconditions::class),
            $container->get(FilterPlanner::class),
            $container->get(EntryValueSelector::class),
        );
    }

    private function makeFilterPlanner(Container $container): FilterPlanner
    {
        return new FilterPlanner(
            $container->get(AssertionPreconditions::class),
            $container->get(ItemRules::class),
            $container->get(EqualityComparatorResolver::class),
        );
    }

    private function makeEntryValueSelector(Container $container): EntryValueSelector
    {
        return new EntryValueSelector(
            $container->get(Schema::class),
            $container->get(DerivedResolver::class),
        );
    }

    private function makeAssertionPreconditions(Container $container): AssertionPreconditions
    {
        return new AssertionPreconditions(
            $container->get(Schema::class),
            $container->get(AttributeSyntaxResolver::class),
            $container->get(UndefinedAttributeTypes::class),
        );
    }

    private function makeUndefinedAttributeTypes(Container $container): UndefinedAttributeTypes
    {
        return new UndefinedAttributeTypes(
            $container->get(Schema::class),
            $container->get(ServerOptions::class)->getSchemaValidationMode(),
        );
    }

    private function makeItemRules(Container $container): ItemRules
    {
        return new ItemRules(
            $container->get(Schema::class),
            $container->get(EqualityComparatorResolver::class),
            new CaseIgnoreComparator(),
            new CaseExactComparator(),
            new IntegerComparator(),
            new BitMaskComparator(requireAllBits: true),
            new BitMaskComparator(requireAllBits: false),
        );
    }

    private function makeAttributeSyntaxResolver(Container $container): AttributeSyntaxResolver
    {
        return new AttributeSyntaxResolver(
            $container->get(Schema::class),
        );
    }

    private function makeEqualityComparatorResolver(Container $container): EqualityComparatorResolver
    {
        return new EqualityComparatorResolver(
            $container->get(Schema::class),
        );
    }

    private function makeDerivedResolver(Container $container): DerivedResolver
    {
        return new DerivedResolver($container->get(ReadEntryInterface::class));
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

    /**
     * Back-links are read under the server's default link cap, as a search reads them.
     */
    private function makeBacklinkReader(Container $container): BacklinkReader
    {
        return new BacklinkReader(
            $container->get(ReadEntryInterface::class),
            $container->get(LinkedAttributes::class)->backlinks(),
            EntryProjection::linkCapFor(
                $container->get(ServedSettings::class)->searchLimits->toSearchLimits()->maxLinkedValues(),
            ),
        );
    }

    /**
     * Replay runs the pipeline stages that need no connection, so it cannot drift from the wire path.
     */
    private function makeWriteRequestReplayer(Container $container): WriteRequestReplayer
    {
        $options = $container->get(ServerOptions::class);
        $consumer = $options->getConsumerConfig();

        return new WriteRequestReplayer(new MiddlewareChain(
            [
                new RequestValidationMiddleware(),
                $container->get(AttributeTypeCanonicalizationMiddleware::class),
                new OperationAuditMiddleware(new OperationAuditor(new EventLogger(
                    $options->getLogger(),
                    $options->getEventLogPolicy(),
                    (new ConnectionContext())->toLogContext(),
                ))),
                new TargetDnSyntaxMiddleware(),
                // A replica replays only changes to its own configuration, refusing the rest rather than referring it.
                ...($consumer === null ? [] : [new ReadOnlyMiddleware(
                    $consumer,
                    $container->get(SeededEntries::class),
                    $container->get(PasswordModifyRequestReader::class),
                    $container->get(TargetLookup::class),
                    mayRefer: false,
                )]),
                $container->get(CriticalControlMiddleware::class),
            ],
            new ReplayWriteHandler(
                new WriteRequestRouter(
                    $container->get(ReplayedPasswordResetHandler::class),
                    $container->get(WriteCommandFactory::class),
                ),
                $container->get(AssertionEvaluator::class),
            ),
        ));
    }

    /**
     * Replayed writes skip the password policy, but a recovered server-owned account still has its lockout lifted.
     */
    private function makeReplayedPasswordResetHandler(Container $container): ReplayedPasswordResetHandler
    {
        return new ReplayedPasswordResetHandler(
            $container->get(ReadBackendInterface::class),
            $container->get(WriteOperationDispatcher::class),
            $container->get(PasswordPolicyResolver::class),
            $container->get(PasswordChangeRecorder::class),
        );
    }

    /**
     * Spelled in the schema's primary type names, as every DN a write places is.
     */
    private function makeNamingContextRegistry(Container $container): NamingContextRegistry
    {
        return NamingContextRegistry::forServer(array_map(
            $container->get(AttributeTypeSpelling::class)->dn(...),
            $container->get(ServerOptions::class)->getDatabaseConfig()->getNamingContexts(),
        ));
    }

    private function makeDirectoryDumper(Container $container): DirectoryDumper
    {
        return new DirectoryDumper(
            $container->get(SubtreeEnumerator::class),
            $container->get(ReadEntryInterface::class),
            $container->get(NamingContextRegistry::class),
            $container->get(FilterEvaluatorInterface::class),
            $container->get(LinkedLeafWitness::class),
            $container->get(AttributeTypeSpelling::class),
        );
    }

    /**
     * The configured change journal, or null when journaling is off.
     */
    private function changeJournal(Container $container): ?ChangeJournalInterface
    {
        return $container->get(ServerOptions::class)->getChangeJournalConfig() === null
            ? null
            : $container->get(ChangeJournalInterface::class);
    }

    private function makeBackend(Container $container): StorageReadBackend
    {
        return new StorageReadBackend(
            reader: $container->get(ReadEntryInterface::class),
            lister: $container->get(ListEntryInterface::class),
            searchStream: $container->get(SearchStreamBuilder::class),
            listOptions: $container->get(StorageListOptionsFactory::class),
            locator: $container->get(EntryLocator::class),
            comparer: $container->get(CompareEvaluator::class),
            membership: $container->get(GroupMembership::class),
        );
    }

    private function makeGroupMembership(Container $container): GroupMembership
    {
        return new GroupMembership(
            $container->get(LinkedValueLookupInterface::class),
            $container->get(LinkedAttributes::class)->backlinks(),
            $container->get(CompareEvaluator::class),
        );
    }

    private function makeCompareEvaluator(Container $container): CompareEvaluator
    {
        return new CompareEvaluator(
            $container->get(FilterEvaluatorInterface::class),
            $container->get(LinkedLeafWitness::class),
        );
    }

    private function makeAddEntryHandler(Container $container): AddEntryHandler
    {
        return new AddEntryHandler(
            writes: $container->get(TransactionalEntryWrite::class),
            placement: $container->get(EntryPlacementGuard::class),
            schemaGate: $container->get(SchemaViolationGate::class),
            operationalAttrs: $container->get(OperationalAttributeGenerator::class),
            rdnValues: $container->get(RdnAttributeValues::class),
            password: $container->get(StoredPassword::class),
            settings: $container->get(StoredSettingsGuard::class),
        );
    }

    private function makeStoredPasswordGuard(Container $container): StoredPasswordGuard
    {
        $passwords = $container->get(ServedSettings::class)->passwords;

        return new StoredPasswordGuard(
            $container->get(PasswordStorageService::class),
            $passwords->getMaxPasswordValues(),
            $passwords->isAllowPreHashedPasswords(),
            $container->get(WriterStanding::class),
        );
    }

    private function makeWriterStanding(Container $container): WriterStanding
    {
        $accessControl = $container->get(ReloadableAccessControl::class);

        // A group of administrators reads its members through the same backend access control does.
        $accessControl->setBackend($container->get(ReadBackendInterface::class));

        return new WriterStanding(new InstalledAdministratorsSubjectMatcher($accessControl));
    }

    private function makeReloadableAccessControl(Container $container): ReloadableAccessControl
    {
        $schema = $container->get(Schema::class);
        $access = $container->get(ServedSettings::class)->access;
        $policies = $container->get(AccessPolicyFactory::class);

        return new ReloadableAccessControl(
            $policies->make(
                $schema,
                $access,
            ),
            $access,
            new StoredAccessPolicy(
                $schema,
                $container->get(StoredAccessSettings::class),
                $policies,
            ),
        );
    }

    private function makeDeleteEntryHandler(Container $container): DeleteEntryHandler
    {
        return new DeleteEntryHandler(
            writes: $container->get(TransactionalEntryWrite::class),
            placement: $container->get(EntryPlacementGuard::class),
            settings: $container->get(StoredSettingsGuard::class),
        );
    }

    private function makeDeleteSubtreeHandler(Container $container): DeleteSubtreeHandler
    {
        $options = $container->get(ServerOptions::class);

        return new DeleteSubtreeHandler(
            placement: $container->get(EntryPlacementGuard::class),
            chunks: $container->get(SubtreeChunkRemover::class),
            eventLogger: new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
            sleeper: $container->get(SleeperInterface::class),
        );
    }

    private function makeSubtreeChunkRemover(Container $container): SubtreeChunkRemover
    {
        return new SubtreeChunkRemover(
            locked: $container->get(LockedEntryAccess::class),
            subtree: $container->get(SubtreeEnumerator::class),
            storage: $container->get(WriteEntryInterface::class),
            settings: $container->get(StoredSettingsGuard::class),
            changeRecorder: $this->changeRecorderFor($container),
        );
    }

    private function makeUpdateEntryHandler(Container $container): UpdateEntryHandler
    {
        return new UpdateEntryHandler(
            writes: $container->get(TransactionalEntryWrite::class),
            mutation: $container->get(EntryMutation::class),
            placement: $container->get(EntryPlacementGuard::class),
            linkedChanges: $container->get(LinkedChanges::class),
            replay: $container->get(LinkedChangeReplay::class),
        );
    }

    private function makeComputeUpdateHandler(Container $container): ComputeUpdateHandler
    {
        return new ComputeUpdateHandler(
            writes: $container->get(TransactionalEntryWrite::class),
            mutation: $container->get(EntryMutation::class),
            placement: $container->get(EntryPlacementGuard::class),
        );
    }

    private function makeMoveEntryHandler(Container $container): MoveEntryHandler
    {
        $recorder = $this->changeRecorderFor($container);

        return new MoveEntryHandler(
            storage: $container->get(WriteEntryInterface::class),
            locked: $container->get(LockedEntryAccess::class),
            mutation: $container->get(EntryMutation::class),
            placement: $container->get(EntryPlacementGuard::class),
            settings: $container->get(StoredSettingsGuard::class),
            linked: $container->get(LinkedAttributes::class),
            locator: $container->get(EntryLocator::class),
            moveRecorder: new SubtreeMoveRecorder(
                $recorder,
                $container->get(SubtreeEnumerator::class),
            ),
        );
    }

    /**
     * Streams search results, post-filtering on the shared evaluator so matching rules follow the configured schema.
     */
    private function makeSearchStreamBuilder(Container $container): SearchStreamBuilder
    {
        return new SearchStreamBuilder(
            $container->get(ServedSettings::class)->searchLimits->toSearchLimits(),
            $container->get(FilterEvaluatorInterface::class),
            $container->get(DerivedResolver::class),
            $container->get(LinkedLeafWitness::class),
        );
    }

    /**
     * Bulk loading reuses the write path's add operation, so it cannot drift from the wire path.
     */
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

    private static function enforcedSchema(Container $container): ?Schema
    {
        return $container->get(ServerOptions::class)->getSchemaValidationMode() === SchemaValidationMode::Strict
            ? $container->get(Schema::class)
            : null;
    }

    private function makeAccessRuleInitializer(Container $container): RuleInitializer
    {
        return $this->makeRuleInitializer(
            $container,
            new AccessRuleKind(
                $container->get(StoredAccessRules::class),
                $container->get(AccessRuleRegistrations::class),
            ),
            array_map(
                AccessRuleEntry::build(...),
                $container->get(ServerOptions::class)
                    ->getInitialSettings()
                    ->getAccess()
                    ->getRules(),
            ),
        );
    }

    private function makeLimitRuleInitializer(Container $container): RuleInitializer
    {
        return $this->makeRuleInitializer(
            $container,
            new LimitRuleKind(
                $container->get(StoredLimitRules::class),
                $container->get(LimitRuleRegistrations::class),
            ),
            array_map(
                LimitRuleEntry::build(...),
                $container->get(ServerOptions::class)
                    ->getInitialSettings()
                    ->getSearchLimits()
                    ->getRules(),
            ),
        );
    }

    /**
     * @param list<Entry> $configured
     */
    private function makeRuleInitializer(
        Container $container,
        RuleKindInterface $kind,
        array $configured,
    ): RuleInitializer {
        $options = $container->get(ServerOptions::class);

        return new RuleInitializer(
            $container->get(ConfigEntryWriter::class),
            $container->get(ReadEntryInterface::class),
            $kind,
            $configured,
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
        );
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
        }

        return new SeededEntries([
            ...$shared,
            SystemPolicyEntry::forManager(),
            SystemPolicyEntry::forNodes(),
            new ManagerEntry(),
        ]);
    }

    /**
     * The writer the server builds its own entries with at startup, before any worker's coroutine exists.
     */
    private function makeConfigEntryWriter(Container $container): ConfigEntryWriter
    {
        $writes = $container->get(WriteEntryInterface::class);
        $transaction = $container->get(TransactionalWriteInterface::class);
        $locks = $container->get(RowLockableInterface::class);

        // Startup has no concurrent writes to serialise, so skip the serializer, which a worker's coroutine drives.
        return new ConfigEntryWriter(
            $writes instanceof SerializedEntryWriter
                ? $container->get(EntryWriter::class)
                : $writes,
            $container->get(ReadEntryInterface::class),
            $transaction instanceof SerializedEntryWriter
                ? $container->get(PdoConnection::class)
                : $transaction,
            $locks instanceof SerializedEntryWriter
                ? $container->get(EntryWriter::class)
                : $locks,
            $this->changeRecorderFor($container),
        );
    }

    private function makeOfflineWrites(Container $container): OfflineWrites
    {
        return new OfflineWrites(
            $container->get(ServerOptions::class),
            $container->get(ServedSettingsReader::class),
            $container->get(ContainerReloadFactory::class),
            $container->get(CarriedServices::class)->with([
                // Kept since a change can also be applied from inside the running server.
                RuntimeInterface::class => $container->get(RuntimeInterface::class),
            ]),
        );
    }

    private function makeLdapImporter(Container $container): LdapImporter
    {
        $options = $container->get(ServerOptions::class);

        return new LdapImporter(
            $container->get(ReadEntryInterface::class),
            $container->get(TransactionalWriteInterface::class),
            new WriteRequestRouter(
                $container->get(WriteOperationDispatcher::class),
                $container->get(WriteCommandFactory::class),
            ),
            $container->get(AttributeTypeSpelling::class),
            new ReferenceGuard($container->get(ReferenceIntegrityInterface::class)),
            new EventLogger(
                $options->getLogger(),
                $options->getEventLogPolicy(),
            ),
        );
    }

    /**
     * Superclasses are added in every mode, while structuralObjectClass is stamped only when validation is on.
     */
    private function makeOperationalAttributeGenerator(Container $container): OperationalAttributeGenerator
    {
        return new OperationalAttributeGenerator(
            $container->get(Schema::class),
            $container->get(ServerOptions::class)->getSchemaValidationMode() !== SchemaValidationMode::Off,
        );
    }

    /**
     * Always built, since the storage limits hold even when validation is Off.
     */
    private function buildSchemaValidator(Container $container): SchemaValidator
    {
        $syntaxResolver = $container->get(AttributeSyntaxResolver::class);

        return new SchemaValidator(
            $container->get(Schema::class),
            $container->get(ServerOptions::class)->getSchemaValidationMode(),
            $syntaxResolver,
            $this->makeSchemaChecks(
                $container,
                $syntaxResolver,
            ),
            $this->makeLimitChecks($container),
        );
    }

    /**
     * Every write runs these in one order, so the first violation decides its result code the same way for each.
     *
     * @return list<SchemaCheckInterface>
     */
    private function makeSchemaChecks(
        Container $container,
        AttributeSyntaxResolver $syntaxResolver,
    ): array {
        $schema = $container->get(Schema::class);

        return [
            // Ahead of the value syntax check, which reports the same value with the less specific code.
            new RdnSyntaxCheck($syntaxResolver),
            new AttributeSyntaxCheck($syntaxResolver),
            new NoUserModificationCheck($schema),
            new DistinctDescriptionsCheck(),
            new EquivalentValuesCheck($container->get(EqualityComparatorResolver::class)),
            new NamingAttributesCheck($schema),
            new StructuralClassChangeCheck(),
            new StructuralClassCheck(),
            new RequiredAttributesCheck($schema),
            new DefinedAttributeTypesCheck($schema),
            new DefinedObjectClassesCheck($schema),
            new AllowedAttributesCheck($schema),
            new SingleValueCheck($schema),
        ];
    }

    /**
     * What an entry may hold, which every validation mode enforces since it guards storage rather than the data model.
     *
     * @return list<SchemaCheckInterface>
     */
    private function makeLimitChecks(Container $container): array
    {
        return [
            new ValueLimitCheck(
                $container->get(Schema::class),
                $container->get(LinkedAttributes::class),
                $container->get(ServedSettings::class)->entryLimits->getMaxAttributeValues(),
            ),
            new ValueSizeCheck($container->get(ValueSizeLimits::class)),
        ];
    }

    /**
     * A recorder that keeps nothing when no change journal is configured to append to.
     */
    private function changeRecorderFor(Container $container): ChangeRecorderInterface
    {
        $journal = $this->changeJournal($container);

        if ($journal === null) {
            return new UnrecordedChanges();
        }

        return new ChangeRecorder(
            $journal,
            $container->get(NamingContextRegistry::class),
            $container->get(ServerOptions::class)->getLogger() ?? new NullLogger(),
        );
    }

    private function makeLockedEntryAccess(Container $container): LockedEntryAccess
    {
        return new LockedEntryAccess(
            transaction: $container->get(TransactionalWriteInterface::class),
            locks: $container->get(RowLockableInterface::class),
            locator: $container->get(EntryLocator::class),
            reader: $container->get(ReadEntryInterface::class),
        );
    }

    private function makeTransactionalEntryWrite(Container $container): TransactionalEntryWrite
    {
        return new TransactionalEntryWrite(
            writes: $container->get(WriteEntryInterface::class),
            transaction: $container->get(TransactionalWriteInterface::class),
            locked: $container->get(LockedEntryAccess::class),
            references: new ReferenceGuard($container->get(ReferenceIntegrityInterface::class)),
            addedLinks: $container->get(AddedLinkGuard::class),
            changeRecorder: $this->changeRecorderFor($container),
        );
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

    /**
     * The journal to sweep, or null when nothing is journaled or the sweeping process could not see it.
     */
    private function sweepableJournal(Container $container): ?ChangeJournalInterface
    {
        $options = $container->get(ServerOptions::class);

        if ($options->getChangeJournalConfig() === null) {
            return null;
        }

        $journal = $this->changeJournal($container);

        if ($journal === null) {
            return null;
        }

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
        $reloads = $container->get(RuntimeInterface::class)->reloadRequester();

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

        $applier = new VerbatimStorageApplier(
            $container->get(ListEntryInterface::class),
            $container->get(WriteEntryInterface::class),
            $container->get(ReadEntryInterface::class),
            $container->get(TransactionalWriteInterface::class),
            new ReplicaMoves(
                $container->get(ReadEntryInterface::class),
                $container->get(ListEntryInterface::class),
                $container->get(WriteEntryInterface::class),
                $container->get(NamingContextRegistry::class),
                $container->get(AttributeTypeSpelling::class),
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
            ),
            consumer: new ReplicaConsumer(
                // Pair reconciliation with forwarding: the store drops forwarded state once the primary's entry replicates back.
                new ReconcilingChangeApplier(
                    new DataSyncCompletionApplier(
                        $applier,
                        $container->get(DataSyncReadiness::class),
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
     * The replica's sync of cn=shared, apart from its data sync so neither one's failure holds up the other.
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
