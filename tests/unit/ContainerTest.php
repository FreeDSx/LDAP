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

namespace Tests\Unit\FreeDSx\Ldap;

use DateTimeImmutable;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\EventLoop\Poller\PollerType;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\Server\Paging\PagingSessions;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\MemoryStoreReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\PendingLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Backend\Write\Operation\StoredPasswordGuard;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Config\ClientCertificates;
use FreeDSx\Ldap\Server\Config\ConfidentialityRequirement;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTasks;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\AttributeCredentialMapper;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\ExternalCredentialMapperInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\SubjectDnCredentialMapper;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\CertificateMapping;
use FreeDSx\Ldap\Server\Config\Stored\CertificateName;
use FreeDSx\Ldap\Server\Config\Stored\Limit\SearchLimitRule;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\ClientProtocolHandler;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Decoder\RequestMessageDecoder;
use FreeDSx\Ldap\Protocol\Decoder\ResponseMessageDecoder;
use FreeDSx\Ldap\Protocol\Factory\ClientProtocolHandlerFactory;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeapAllocation;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\Protocol\Queue\ClientQueueInstantiator;
use FreeDSx\Ldap\Protocol\RootDseLoader;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerFactoryMap;
use FreeDSx\Ldap\Protocol\Queue\Response\MetricsResponseInterceptor;
use FreeDSx\Ldap\Protocol\Authenticator;
use FreeDSx\Ldap\Protocol\Authorization\AuthzIdResolver;
use FreeDSx\Ldap\Protocol\Authorization\DispatchAuthorizer;
use FreeDSx\Ldap\Protocol\Bind\AnonymousBind;
use FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder\MechanismOptionsBuilderFactory;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslAuthorizer;
use FreeDSx\Ldap\Protocol\Bind\Sasl\SaslExchange;
use FreeDSx\Ldap\Protocol\Bind\SaslBind;
use FreeDSx\Ldap\Protocol\Bind\SimpleBind;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\Factory\HandlerContext;
use FreeDSx\Ldap\Protocol\Factory\ProtocolHandlerProvider;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\Queue\Budget\IdentityShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\Queue\RequestArrival;
use FreeDSx\Ldap\Protocol\Queue\RequestLimits;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Protocol\Queue\Response\SignalPoller;
use FreeDSx\Ldap\Protocol\Queue\ServerQueue;
use FreeDSx\Ldap\Protocol\RequestDispatcher;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Protocol\SessionCloser;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AssertionEvaluator;
use FreeDSx\Ldap\Protocol\Session\SessionEnding;
use FreeDSx\Ldap\Protocol\Session\SessionTeardownInterface;
use FreeDSx\Ldap\Protocol\SessionEndPolicy;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeAdmission;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\PasswordPolicyAwareAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\SaslBindPolicyEnforcer;
use FreeDSx\Ldap\Server\Config\ConnectionProtection;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\Replication\ReplicationConfidentiality;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Middleware\Identity\AuthorizationResolutionMiddleware;
use FreeDSx\Ldap\Server\Middleware\Identity\BindMiddleware;
use FreeDSx\Ldap\Server\Middleware\Gate\ConfidentialityMiddleware;
use FreeDSx\Ldap\Server\Middleware\Outcome\OperationAuditMiddleware;
use FreeDSx\Ldap\Server\Middleware\RequestState\PasswordPolicyRequestMiddleware;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareChain;
use FreeDSx\Ldap\Server\Middleware\Gate\ReadOnlyMiddleware;
use FreeDSx\Ldap\Server\Middleware\Gate\ReplicationConfidentialityMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\RequestValidationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Outcome\ResponseWriterMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\TargetDnSyntaxMiddleware;
use FreeDSx\Ldap\Server\Backend\Write\AccountLockWriteHandler;
use FreeDSx\Ldap\Server\Backend\Write\PasswordPolicyWriteHandler;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindOutcomeReporter;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyBindGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyContext;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\ImmediateWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\SwooleWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\SerializedEntryWriter;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\SerializingReplicaPasswordStateStore;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\NoSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Schema\Validation\SchemaValidator;
use FreeDSx\Ldap\Schema\Validation\ValueSizeLimits;
use FreeDSx\Ldap\Server\Backend\NonResettable;
use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedResolver;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Container\CarriedServices;
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\RetentionSweeper;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Write\OperationalAttributeGenerator;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyGateInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyReason;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NoCredentialPolicyGate;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\CredentialGatedBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\HeldPasswordBindNameResolver;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupClosureInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\EntryAuthenticatorInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\PasswordAuthenticator;
use FreeDSx\Ldap\Server\Metrics\File\FileSnapshotProvider;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\MetricsSnapshotProvider;
use FreeDSx\Ldap\Server\Metrics\Recorder\MetricsRecorderChain;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsFlushInterface;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Rollup\NoMetricsFlush;
use FreeDSx\Ldap\Server\Metrics\Store\ArrayMetricsStore;
use FreeDSx\Ldap\Server\Metrics\Store\MetricsStoreInterface;
use FreeDSx\Ldap\Server\Metrics\Store\SwooleTableMetricsStore;
use FreeDSx\Ldap\Server\Middleware\Control\AssertionMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\AttributeTypeCanonicalizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\Control\CriticalControlMiddleware;
use FreeDSx\Ldap\Server\Middleware\Outcome\MetricsMiddleware;
use FreeDSx\Ldap\Server\Middleware\Access\OperationAuthorizationMiddleware;
use FreeDSx\Ldap\Server\Middleware\RequestState\ResourceLimitMiddleware;
use FreeDSx\Ldap\Server\Middleware\Request\ValueSizeMiddleware;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy\PasswordPolicyBindStrategyInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyResolver;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskNotStartedException;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\OpenFileLimit;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitResolver;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Proxy\ProxyBindResetMiddleware;
use FreeDSx\Ldap\Server\Proxy\ProxyRequestPipeline;
use FreeDSx\Ldap\Server\Proxy\ProxyUpstreamSession;
use FreeDSx\Ldap\Server\Initialization\ServerInitialization;
use FreeDSx\Ldap\Server\ServerProtocolFactory;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerRunner as FiberServerRunner;
use FreeDSx\Ldap\Server\ServerRunner\PcntlServerRunner;
use FreeDSx\Ldap\Server\ServerRunner\ProcessTraits;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\SocketRuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Storage\StorageRuntimeInterface;
use FreeDSx\Ldap\Server\ServerRunner\ServerRunnerInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\PooledServerRunner;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\ServerRunner as SwooleServerRunner;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\Logging\ConfigRefusesCredentialsReason;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncReadiness;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use FreeDSx\Socket\Io\Waiter\StreamWaiterInterface;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketInterface;
use FreeDSx\Socket\SocketPool;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LogLevel;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\CapturingAuditSink;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\FindsPolicyChangesTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

use function array_map;
use function str_repeat;
use function strlen;
use function substr;

class ContainerTest extends TestCase
{
    use FindsPolicyChangesTrait;
    use RequiresExtensionsTrait;

    private const EXTENDED_OPERATION_OID = '1.2.3.4';

    /**
     * One database per test process, as a fixed shared file outlives the schema that wrote it.
     */
    private static ?ThrowawaySqliteDatabase $sharedDatabase = null;

    private Container $subject;

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();

        self::$sharedDatabase?->drop();
        self::$sharedDatabase = null;
    }

    protected function setUp(): void
    {
        parent::setUp();

        $this->subject = Container::forServer(TestServerOptions::defaults());
    }

    public function test_in_memory_storage_writes_to_one_store_and_reads_it_through_one_reader(): void
    {
        $container = Container::forServer(
            new ServerOptions(TestServerOptions::database(new InMemoryStorageConfig())),
        );
        $storage = $container->get(InMemoryStorage::class);
        $reader = $container->get(MemoryStoreReader::class);

        self::assertSame(
            [$reader, $reader, $reader, $storage, $storage],
            [
                $container->get(ReadEntryInterface::class),
                $container->get(ListEntryInterface::class),
                $container->get(LinkedValueLookupInterface::class),
                $container->get(WriteEntryInterface::class),
                $container->get(TransactionalWriteInterface::class),
            ],
        );
    }

    public function test_the_schema_keeps_its_time_when_the_options_change_in_place(): void
    {
        $clock = FrozenClock::fromString('2026-10-12T10:00:00Z');
        $options = TestServerOptions::defaults()->setSchemaConfig(new SchemaConfig($clock));
        $container = Container::forServer($options);
        $schema = $container->get(Schema::class);

        $clock->setTo(new DateTimeImmutable('2026-10-12T11:00:00Z'));
        $options->getSchemaConfig()->addSource(FixedSchemaSource::withAttributeTypes());

        self::assertEquals(
            new ResolvedSchema(
                $schema,
                new DateTimeImmutable('2026-10-12T10:00:00Z'),
            ),
            $container->get(ResolvedSchema::class),
        );
    }

    public function test_a_reload_reads_the_carried_in_memory_store_under_its_own_schema(): void
    {
        $first = KeyedNamingContexts::in(Container::forServer(TestServerOptions::unvalidatedCore()));
        $storage = $first->get(InMemoryStorage::class);
        $storage->store(EntryFixture::withUuid(Entry::fromArray(
            'dc=example,dc=com',
            ['dc' => ['example']],
        )));
        $reloaded = KeyedNamingContexts::in(Container::forServer(
            TestServerOptions::unvalidated(
                FixedSchemaSource::withAttributeTypes(new AttributeType(
                    '1.3.6.1.4.1.99999.13.2',
                    ['employeeLogin'],
                    superTypeOid: '0.9.2342.19200300.100.1.1',
                )),
            ),
            [InMemoryStorage::class => $storage],
        ));
        $storage->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=x,dc=example,dc=com',
            ['cn' => ['x'], 'employeeLogin' => ['jdoe']],
        )));

        $listed = $reloaded->get(ListEntryInterface::class)->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(''),
                subtree: true,
            ),
            filter: Filters::equal(
                'uid',
                'jdoe',
            ),
        ));

        self::assertContains(
            'cn=x,dc=example,dc=com',
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                iterator_to_array(
                    $listed->entries(),
                    false,
                ),
            ),
        );
    }

    public function test_a_reload_keeps_the_pending_link_writer_a_data_sync_holds(): void
    {
        $container = Container::forServer(new ServerOptions(TestServerOptions::database(
            PdoConfig::forSqlite(':memory:'),
        )));

        self::assertSame(
            $container->get(PendingLinkWriter::class),
            $container->get(CarriedServices::class)->instances()[PendingLinkWriter::class] ?? null,
        );
    }

    public function test_a_reload_builds_its_own_pdo_readers_and_writers(): void
    {
        $container = Container::forServer(new ServerOptions(TestServerOptions::database(
            PdoConfig::forSqlite(':memory:'),
        )));
        $carried = $container->get(CarriedServices::class)->instances();

        self::assertSame(
            [false, false, false],
            [
                isset($carried[EntryReader::class]),
                isset($carried[EntryLister::class]),
                isset($carried[SerializedEntryWriter::class]),
            ],
        );
    }

    public function test_a_replica_never_applies_the_policy_configured_in_php(): void
    {
        $options = TestServerOptions::replicaOn(PdoConfig::forSqlite(':memory:'));
        $options->getInitialSettings()->setPasswordPolicy(new PasswordPolicy());

        self::assertNull(
            Container::forServer($options)
                ->get(PasswordPolicyResolver::class)
                ->resolveDefault(),
        );
    }

    public function test_an_administrator_named_by_an_alias_may_store_a_pre_hashed_password(): void
    {
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()
            ->setAccess(new AccessSettings(['commonName=admin,dc=foo,dc=bar']));
        $container = Container::forServer($options);

        $this->expectNotToPerformAssertions();

        $container->get(StoredPasswordGuard::class)->assertStorable(
            new Entry(
                new Dn('cn=user,dc=foo,dc=bar'),
                new Attribute(
                    'userPassword',
                    '{SSHA}c2FsdGVkaGFzaA==',
                ),
            ),
            [],
            new WriteContext(
                BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
                new ControlBag(),
            ),
        );
    }

    #[DataProvider('otherUserSpellingProvider')]
    public function test_a_search_limit_rule_naming_its_subject_a_type_another_way_applies(string $dn): void
    {
        $container = self::containerLimiting(RuleSubject::user($dn));

        self::assertSame(
            3,
            $container->get(SearchLimitResolver::class)
                ->resolve(BindToken::fromDn('cn=user,dc=foo,dc=bar'))
                ->maxSearchSize(),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function otherUserSpellingProvider(): iterable
    {
        yield 'an alias' => ['commonName=user,dc=foo,dc=bar'];
        yield 'an OID' => ['2.5.4.3=user,dc=foo,dc=bar'];
    }

    public function test_a_search_limit_rule_for_the_administrators_follows_the_policy_in_force(): void
    {
        $container = self::containerLimiting(RuleSubject::administrators());
        $resolver = $container->get(SearchLimitResolver::class);
        $user = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $before = $resolver->resolve($user)->maxSearchSize();

        $container->get(ReloadableAccessControl::class)->replace(new RuleBasedAccessControl(
            AclRules::fromEmpty()->replaceAdministrators(Subject::dn('cn=user,dc=foo,dc=bar')),
        ));

        self::assertNotSame(
            3,
            $before,
        );
        self::assertSame(
            3,
            $resolver->resolve($user)->maxSearchSize(),
        );
    }

    public function test_a_search_limit_rule_applies_to_each_of_its_subjects(): void
    {
        $resolver = self::containerLimiting(
            RuleSubject::anonymous(),
            RuleSubject::user('cn=user,dc=foo,dc=bar'),
        )->get(SearchLimitResolver::class);

        self::assertSame(
            [3, 3, 1000],
            [
                $resolver->resolve(new AnonToken())->maxSearchSize(),
                $resolver->resolve(BindToken::fromDn('cn=user,dc=foo,dc=bar'))->maxSearchSize(),
                $resolver->resolve(BindToken::fromDn('cn=other,dc=foo,dc=bar'))->maxSearchSize(),
            ],
        );
    }

    public function test_a_pdo_config_reads_and_lists_in_place_but_writes_through_the_serializing_writer(): void
    {
        $container = Container::forServer(
            new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite(':memory:'))),
        );

        self::assertInstanceOf(
            EntryReader::class,
            $container->get(ReadEntryInterface::class),
        );
        self::assertInstanceOf(
            EntryLister::class,
            $container->get(ListEntryInterface::class),
        );
        self::assertInstanceOf(
            SerializedEntryWriter::class,
            $container->get(WriteEntryInterface::class),
        );
        self::assertSame(
            $container->get(WriteEntryInterface::class),
            $container->get(TransactionalWriteInterface::class),
        );
    }

    public function test_pdo_storage_writes_in_place_outside_the_swoole_runner(): void
    {
        $container = Container::forServer(
            new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite(':memory:'))),
        );

        self::assertInstanceOf(
            ImmediateWriterQueue::class,
            $container->get(WriterQueueInterface::class),
        );
    }

    public function test_pdo_storage_serializes_writes_under_the_swoole_runner_when_configured(): void
    {
        $this->requireSwoole();

        $database = ThrowawaySqliteDatabase::create();
        $container = Container::forServer(
            (new ServerOptions(TestServerOptions::database(
                $database->config()
                    ->setSerializeSwooleWrites(true),
            )))->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole)),
        );

        try {
            self::assertInstanceOf(
                SwooleWriterQueue::class,
                $container->get(WriterQueueInterface::class),
            );
        } finally {
            $database->drop();
        }
    }

    public function test_pdo_storage_writes_in_place_under_the_swoole_runner_when_not_serializing(): void
    {
        $container = Container::forServer(
            (new ServerOptions(TestServerOptions::database(
                PdoConfig::forSqlite('/tmp/unused.sqlite')
                    ->setSerializeSwooleWrites(false),
            )))->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole)),
        );

        self::assertInstanceOf(
            ImmediateWriterQueue::class,
            $container->get(WriterQueueInterface::class),
        );
    }

    /**
     * @param class-string $class
     */
    #[DataProvider('sharedSingletonDataProvider')]
    public function test_it_shares_one_instance(string $class): void
    {
        self::assertSame(
            $this->subject->get($class),
            $this->subject->get($class),
        );
    }

    /**
     * @param class-string $class
     */
    #[DataProvider('connectionServiceDataProvider')]
    public function test_a_connection_scope_builds_one_instance_of_a_connection_service(string $class): void
    {
        $scope = $this->openConnectionScope($this->saslAndManagerContainer());

        self::assertSame(
            $scope->get($class),
            $scope->get($class),
        );
    }

    /**
     * @param class-string $class
     */
    #[DataProvider('connectionServiceDataProvider')]
    public function test_each_connection_scope_builds_its_own_connection_services(string $class): void
    {
        $container = $this->saslAndManagerContainer();

        self::assertNotSame(
            $this->openConnectionScope($container)->get($class),
            $this->openConnectionScope($container)->get($class),
        );
    }

    #[DataProvider('connectionOptionsDataProvider')]
    public function test_a_connection_scope_builds_the_protocol_handler(ServerOptions $options): void
    {
        $scope = Container::forServer($options)->forConnection(
            $this->createMock(Socket::class),
            new ConnectionContext(),
        );

        self::assertInstanceOf(
            ServerProtocolHandler::class,
            $scope->get(ServerProtocolHandler::class),
        );
    }

    public function test_a_replica_resolves_the_read_only_middleware(): void
    {
        $container = Container::forServer(TestServerOptions::defaults()->setReplicationConfig(
            TestServerOptions::replicaRole(),
        ));

        self::assertInstanceOf(
            ReadOnlyMiddleware::class,
            $container->get(ReadOnlyMiddleware::class),
        );
    }

    public function test_a_replica_reads_from_its_primary_for_at_most_the_idle_timeout(): void
    {
        $consumer = (new ConsumerConfig(new ClientOptions()))->setIdleTimeout(7);

        $this->resolveReplicaTasks($consumer);

        self::assertSame(
            7,
            $consumer->getPrimary()->getTimeoutRead(),
        );
    }

    public function test_a_replica_with_no_idle_timeout_reads_from_its_primary_without_a_limit(): void
    {
        $consumer = (new ConsumerConfig(new ClientOptions()))->setIdleTimeout(0);

        $this->resolveReplicaTasks($consumer);

        self::assertSame(
            -1,
            $consumer->getPrimary()->getTimeoutRead(),
        );
    }

    public function test_a_replica_stamps_a_failure_at_its_own_clock(): void
    {
        $recorder = Container::forServer(TestServerOptions::defaults()->setReplicationConfig(
            TestServerOptions::replicaRole(),
        ))->get(BindFailureRecorder::class);
        $later = (new DateTimeImmutable())->modify('+1 hour');

        self::assertLessThan(
            GeneralizedTime::formatWithFraction($later),
            $this->stampedFailure(
                $recorder,
                $later,
            ),
        );
    }

    public function test_a_writable_server_stamps_a_failure_after_the_newest_it_holds(): void
    {
        $later = (new DateTimeImmutable())->modify('+1 hour');

        self::assertGreaterThan(
            GeneralizedTime::formatWithFraction($later),
            $this->stampedFailure(
                $this->subject->get(BindFailureRecorder::class),
                $later,
            ),
        );
    }

    public function test_a_replica_stamps_a_grace_login_at_its_own_clock(): void
    {
        $recorder = Container::forServer(TestServerOptions::defaults()->setReplicationConfig(
            TestServerOptions::replicaRole(),
        ))->get(BindSuccessRecorder::class);
        $later = (new DateTimeImmutable())->modify('+1 hour');

        self::assertLessThan(
            GeneralizedTime::formatWithFraction($later),
            $this->stampedGraceLogin(
                $recorder,
                $later,
            ),
        );
    }

    public function test_a_writable_server_stamps_a_grace_login_after_the_newest_it_holds(): void
    {
        $later = (new DateTimeImmutable())->modify('+1 hour');

        self::assertGreaterThan(
            GeneralizedTime::formatWithFraction($later),
            $this->stampedGraceLogin(
                $this->subject->get(BindSuccessRecorder::class),
                $later,
            ),
        );
    }

    public function test_the_read_only_middleware_is_refused_without_a_consumer_config(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The read-only middleware requires a consumer config.');

        $this->subject->get(ReadOnlyMiddleware::class);
    }

    public function test_a_connection_scope_resolves_shared_services_from_the_container(): void
    {
        self::assertSame(
            $this->subject->get(ReadEntryInterface::class),
            $this->openConnectionScope($this->subject)->get(ReadEntryInterface::class),
        );
    }

    public function test_a_connection_scope_hands_its_handlers_its_own_password_policy_writes(): void
    {
        $scope = $this->openConnectionScope($this->subject);
        $context = $scope->get(HandlerContext::class);

        self::assertInstanceOf(
            PasswordPolicyWriteHandler::class,
            $context->writeHandler,
        );
        self::assertSame(
            $scope->get(PasswordPolicyWriteHandler::class),
            $context->writeHandler,
        );
        self::assertSame(
            $scope->get(PasswordPolicyChangeGuard::class),
            $context->changeGuard,
        );
        self::assertSame(
            $scope->get(AccountChangeReporter::class),
            $context->accountChanges,
        );
    }

    public function test_every_connection_scope_shares_the_request_budget(): void
    {
        $budget = $this->subject->get(RequestBudget::class);

        self::assertSame(
            $budget,
            $this->openConnectionScope($this->subject)->get(RequestBudget::class),
        );
        self::assertSame(
            $budget,
            $this->openConnectionScope($this->subject)->get(RequestBudget::class),
        );
    }

    public function test_a_connection_scope_resolves_the_socket_and_context_it_was_opened_with(): void
    {
        $socket = $this->createMock(Socket::class);
        $context = new ConnectionContext();
        $scope = $this->subject->forConnection(
            $socket,
            $context,
        );

        self::assertSame(
            $socket,
            $scope->get(SocketInterface::class),
        );
        self::assertSame(
            $context,
            $scope->get(ConnectionContext::class),
        );
    }

    /**
     * @param class-string $class
     */
    #[DataProvider('connectionServiceDataProvider')]
    public function test_a_connection_service_is_refused_outside_a_connection_scope(string $class): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('is connection scoped');

        $this->subject->get($class);
    }

    public function test_a_connection_scope_cannot_open_another_connection_scope(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('A connection scope can only be opened on a server container.');

        $this->openConnectionScope($this->openConnectionScope($this->subject));
    }

    public function test_a_connection_scope_cannot_be_opened_on_a_client_container(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('A connection scope can only be opened on a server container.');

        $this->openConnectionScope(Container::forClient(new ClientOptions()));
    }

    public function test_a_connection_service_cannot_be_seeded_into_the_container(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('is connection scoped and cannot be seeded into the container.');

        Container::forServer(
            TestServerOptions::defaults(),
            [EventLogger::class => new EventLogger(null)],
        );
    }

    public function test_a_reload_keeps_the_in_memory_journal_so_its_records_survive(): void
    {
        $container = Container::forServer(
            (new ServerOptions(TestServerOptions::database(new InMemoryStorageConfig())))
                ->setChangeJournalConfig(new ChangeJournalConfig()),
        );

        self::assertSame(
            $container->get(InMemoryChangeJournal::class),
            $container->get(CarriedServices::class)->instances()[InMemoryChangeJournal::class] ?? null,
        );
    }

    public function test_a_reload_builds_its_own_audited_journal_around_the_kept_records(): void
    {
        $container = Container::forServer(
            (new ServerOptions(TestServerOptions::database(new InMemoryStorageConfig())))
                ->setChangeJournalConfig(new ChangeJournalConfig(auditSink: new CapturingAuditSink())),
        );

        self::assertArrayNotHasKey(
            ChangeJournalInterface::class,
            $container->get(CarriedServices::class)->instances(),
        );
    }

    public function test_a_reloaded_access_policy_reaches_the_policy_the_server_decides_with(): void
    {
        $options = TestServerOptions::defaults();
        $container = Container::forServer($options);
        $accessControl = $container->get(AccessControlInterface::class);
        $allowedBefore = self::allowsTheExtendedOperation($accessControl);

        $generation = $container->get(ContainerReloadFactory::class)->rebuild(
            (clone $options)->setInitialSettings(
                (new InitialSettings())->setAccess(new AccessSettings(['cn=user,dc=foo,dc=bar'])),
            ),
            $container->get(CarriedServices::class)->instances(),
        );
        $generation->get(FollowedConfigurationInterface::class)->adopt();

        self::assertSame(
            [false, true],
            [$allowedBefore, self::allowsTheExtendedOperation($accessControl)],
        );
    }

    public function test_a_reload_keeps_the_naming_context_keys_it_read(): void
    {
        $container = Container::forServer(new ServerOptions(TestServerOptions::database(
            PdoConfig::forSqlite(':memory:'),
        )));

        self::assertSame(
            $container->get(NamingContextKeys::class),
            $container->get(CarriedServices::class)->instances()[NamingContextKeys::class] ?? null,
        );
    }

    public function test_a_reload_keeps_how_the_runner_shares_storage(): void
    {
        $container = Container::forServer(TestServerOptions::defaults());

        self::assertSame(
            $container->get(StorageRuntimeInterface::class),
            $container->get(CarriedServices::class)->instances()[StorageRuntimeInterface::class] ?? null,
        );
    }

    public function test_a_reload_keeps_the_substring_index_it_chose(): void
    {
        $container = Container::forServer(new ServerOptions(TestServerOptions::database(
            PdoConfig::forSqlite(':memory:'),
        )));

        self::assertSame(
            $container->get(SubstringIndexSelection::class),
            $container->get(CarriedServices::class)->instances()[SubstringIndexSelection::class] ?? null,
        );
    }

    public function test_a_replica_connection_is_given_the_credential_policy_gate(): void
    {
        $scope = $this->openConnectionScope(Container::forServer(TestServerOptions::replicaOn(
            PdoConfig::forSqlite(':memory:'),
        )));

        self::assertInstanceOf(
            CredentialPolicyGate::class,
            $scope->get(CredentialPolicyGateInterface::class),
        );
    }

    public function test_a_connection_to_a_server_that_is_not_a_replica_is_given_no_credential_policy_gate(): void
    {
        $scope = $this->openConnectionScope(Container::forServer(TestServerOptions::defaults()));

        self::assertInstanceOf(
            NoCredentialPolicyGate::class,
            $scope->get(CredentialPolicyGateInterface::class),
        );
    }

    public function test_the_credential_policy_evaluator_resolved_first_reads_a_nested_group_of_administrators(): void
    {
        $member = 'cn=bob,dc=foo,dc=bar';
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()
            ->setAccess(new AccessSettings(administratorGroups: ['cn=admins,dc=foo,dc=bar']));
        $container = Container::forServer(
            $options,
            [InMemoryStorage::class => EntryFixture::inMemoryStorage(
                Entry::fromArray(
                    'dc=foo,dc=bar',
                    ['objectClass' => ['domain'], 'dc' => ['foo']],
                ),
                Entry::fromArray(
                    $member,
                    ['objectClass' => ['person'], 'cn' => ['bob'], 'sn' => ['bob']],
                ),
                Entry::fromArray(
                    'cn=db-admins,dc=foo,dc=bar',
                    ['objectClass' => ['groupOfNames'], 'cn' => ['db-admins'], 'member' => [$member]],
                ),
                Entry::fromArray(
                    'cn=admins,dc=foo,dc=bar',
                    ['objectClass' => ['groupOfNames'], 'cn' => ['admins'], 'member' => ['cn=db-admins,dc=foo,dc=bar']],
                ),
            )],
        );

        $evaluator = $container->get(CredentialPolicyEvaluator::class);

        self::assertSame(
            CredentialPolicyReason::Administrator,
            $evaluator->decide(
                new Dn($member),
                $evaluator->resolve(
                    new CredentialPolicy(),
                    new Dn('dc=foo,dc=bar'),
                ),
            )->reason,
        );
    }

    public function test_a_replica_reload_carries_its_data_sync_readiness(): void
    {
        $container = Container::forServer((new ServerOptions(TestServerOptions::database(
            PdoConfig::forSqlite(':memory:'),
        )))->setReplicationConfig(ReplicationConfig::forReplica(
            new NodeId('replica'),
            new ConsumerConfig(new ClientOptions()),
        )));

        self::assertSame(
            $container->get(DataSyncReadiness::class),
            $container->get(CarriedServices::class)->instances()[DataSyncReadiness::class] ?? null,
        );
    }

    public function test_a_reload_carries_no_data_sync_readiness_for_a_server_that_is_not_a_replica(): void
    {
        $container = Container::forServer(new ServerOptions(TestServerOptions::database(new InMemoryStorageConfig())));

        self::assertArrayNotHasKey(
            DataSyncReadiness::class,
            $container->get(CarriedServices::class)->instances(),
        );
    }

    public function test_a_reload_carries_no_change_journal_when_journaling_is_off(): void
    {
        $container = Container::forServer(new ServerOptions(TestServerOptions::database(new InMemoryStorageConfig())));

        self::assertArrayNotHasKey(
            InMemoryChangeJournal::class,
            $container->get(CarriedServices::class)->instances(),
        );
    }

    public function test_a_search_naming_no_limits_runs_under_the_limits_of_the_reloaded_configuration(): void
    {
        $options = new ServerOptions(TestServerOptions::database(new InMemoryStorageConfig()));
        $container = Container::forServer(
            $options,
            [InMemoryStorage::class => EntryFixture::inMemoryStorage(
                Entry::fromArray(
                    'dc=foo,dc=bar',
                    [
                        'objectClass' => ['domain'],
                        'dc' => ['foo'],
                    ],
                ),
                Entry::fromArray(
                    'cn=a,dc=foo,dc=bar',
                    [
                        'objectClass' => ['applicationProcess'],
                        'cn' => ['a'],
                    ],
                ),
            )],
        );
        $reloaded = clone $options;
        $reloaded->getInitialSettings()->setSearchLimits(new SearchLimitSettings(maxSearchLookthrough: 1));
        $generation = $container->get(ContainerReloadFactory::class)->rebuild(
            $reloaded,
            $container->get(CarriedServices::class)->instances(),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        iterator_to_array($generation->get(ReadBackendInterface::class)->search(
            Operations::search(Filters::present('objectClass'))
                ->base('dc=foo,dc=bar')
                ->useSubtreeScope(),
            SubentryVisibility::Hide,
        )->entries());
    }

    public function test_the_first_configuration_served_warns_when_the_server_memory_fits_fewer_connections(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $logger = new RecordingLogger();

        $this->containerFor(TestServerOptions::defaults()
            ->setLogger($logger)
            ->setRunnerConfig(RunnerConfig::forPcntl()->setMemoryLimit(1_073_741_824)))
            ->get(ServerRunnerInterface::class);

        self::assertSame(
            [
                [
                    LogLevel::WARNING,
                    ConcurrencyLimitReason::ServerMemoryLimit->value,
                ],
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_a_swoole_pool_shares_the_server_memory_between_its_workers_and_its_task_process(): void
    {
        self::assertSame(
            200_000_000,
            $this->containerFor(
                (new ServerOptions(TestServerOptions::database($this->sharedStorage())))
                    ->setRunnerConfig(RunnerConfig::forSwoole(4)->setMemoryLimit(1_000_000_000)),
            )->get(ServerMemory::class)->processShare(),
        );
    }

    public function test_workers_clamped_to_one_process_leave_it_all_of_the_server_memory(): void
    {
        self::assertSame(
            1_000_000_000,
            $this->containerFor(TestServerOptions::defaults()
                ->setRunnerConfig(RunnerConfig::forSwoole(4)->setMemoryLimit(1_000_000_000)))
                ->get(ServerMemory::class)
                ->processShare(),
        );
    }

    public function test_only_the_fiber_runner_applies_the_configured_fiber_stack_size(): void
    {
        ini_set(
            'fiber.stack_size',
            '1M',
        );
        $sizes = [];

        try {
            foreach ([RunnerConfig::forPcntl(), RunnerConfig::forFiber()] as $runnerConfig) {
                $this->containerFor(TestServerOptions::defaults()
                    ->setRunnerConfig($runnerConfig->setFiberStackSize(524_288)))
                    ->get(ServerMemory::class)
                    ->limitFiberStacks();
                $sizes[] = ini_get('fiber.stack_size');
            }
        } finally {
            ini_restore('fiber.stack_size');
        }

        self::assertSame(
            ['1M', '524288'],
            $sizes,
        );
    }

    public function test_the_fiber_runner_starts_no_task_once_the_memory_limit_is_reached(): void
    {
        $container = $this->containerFor(
            TestServerOptions::defaults()->setRunnerConfig(RunnerConfig::forFiber()),
            new MemoryLimit(1_048_576),
        );

        $this->expectException(TaskNotStartedException::class);

        $container->get(EventLoopTaskSpawner::class)
            ->spawn(static fn(): null => null);
    }

    public function test_the_first_configuration_served_warns_of_a_confidentiality_requirement_it_cannot_satisfy(): void
    {
        $logger = new RecordingLogger();
        $options = TestServerOptions::defaults()
            ->setLogger($logger)
            ->setRunnerConfig(RunnerConfig::forFiber());
        $options->getInitialSettings()->setAuth(new AuthSettings(
            requireConfidentiality: ConfidentialityRequirement::CredentialBind,
        ));

        $this->containerFor($options)->get(ServerRunnerInterface::class);

        self::assertContains(
            ConfigRefusesCredentialsReason::ConfidentialityUnsatisfiable->value,
            $logger->valuesOf(
                ServerEvent::ConfigRefusesCredentials,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_fork_resets_the_pdo_connection_so_no_child_keeps_one_opened_before_it(): void
    {
        $container = Container::forServer(
            new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite(':memory:'))),
        );

        self::assertSame(
            $container->get(PdoConnection::class),
            $container->get(ResettableInterface::class),
        );
    }

    public function test_a_fork_resets_nothing_for_in_memory_storage(): void
    {
        $container = Container::forServer(
            new ServerOptions(TestServerOptions::database(new InMemoryStorageConfig())),
        );

        self::assertInstanceOf(
            NonResettable::class,
            $container->get(ResettableInterface::class),
        );
    }

    public function test_a_pdo_config_without_substring_indexing_resolves_the_null_index(): void
    {
        $container = Container::forServer(new ServerOptions(TestServerOptions::database(
            PdoConfig::forSqlite(':memory:')
                ->setSubstringIndexMode(SubstringIndexMode::None),
        )));

        self::assertInstanceOf(
            NoSubstringIndex::class,
            $container->get(SubstringIndexInterface::class),
        );
    }

    public function test_the_replica_password_store_is_pdo_backed_for_a_pdo_config(): void
    {
        $container = Container::forServer(
            new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite(':memory:'))),
        );

        self::assertInstanceOf(
            SerializingReplicaPasswordStateStore::class,
            $container->get(ReplicaPasswordStateStoreInterface::class),
        );
    }

    public function test_the_replica_password_store_is_refused_for_a_non_pdo_config(): void
    {
        $this->expectException(RuntimeException::class);

        $this->subject->get(ReplicaPasswordStateStoreInterface::class);
    }

    public function test_a_manager_password_under_an_unsalted_scheme_is_refused(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(
            'The manager password must be an {ARGON2} argon2id, {BCRYPT} or {CRYPT} hash at the minimum hash cost',
        );

        $this->startOnFiber(
            TestServerOptions::forStorage($this->sharedStorage())
                ->setInitialSettings(TestServerOptions::withoutPolicy()->setManagerPassword('{SHA}aGFzaA==')),
        );
    }

    public function test_a_cleartext_manager_password_is_refused(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The manager password must be given hashed, under a one-way {SCHEME} prefix.');

        $this->startOnFiber(
            TestServerOptions::forStorage($this->sharedStorage())
                ->setInitialSettings(TestServerOptions::withoutPolicy()->setManagerPassword('a-cleartext-secret')),
        );
    }

    public function test_a_naming_context_spelling_a_reserved_name_with_a_type_alias_is_refused_at_startup(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The naming context "commonName=config" overlaps the server\'s own "cn=config".');

        $this->startOnFiber(new ServerOptions(new DatabaseConfig(
            $this->sharedStorage(),
            ['commonName=config'],
        )));
    }

    public function test_a_replica_syncing_part_of_a_declared_naming_context_is_refused_at_startup(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $container = $this->containerFor((new ServerOptions(new DatabaseConfig(
            $this->sharedStorage(),
            ['dc=example,dc=com'],
        )))
            ->setReplicationConfig(ReplicationConfig::forReplica(
                new NodeId('replica'),
                (new ConsumerConfig(
                    (new ClientOptions())->setBaseDn('ou=people,dc=example,dc=com'),
                ))->setUseStartTls(true),
            )));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The replica syncs from "ou=people,dc=example,dc=com"');

        $container->get(ServerInitialization::class)->start();
    }

    public function test_a_naming_context_declared_with_a_type_alias_holds_the_entries_beneath_it(): void
    {
        $registry = $this->containerFor(new ServerOptions(DatabaseConfig::inMemory([
            'domainComponent=example,dc=com',
        ])))->get(NamingContextRegistry::class);

        self::assertTrue($registry->isRoot(new Dn('dc=example,dc=com')));
        self::assertNotNull($registry->contextOf(new Dn('cn=x,dc=example,dc=com')));
    }

    public function test_starting_with_cleartext_password_storage_warns(): void
    {
        $logger = new RecordingLogger();
        $options = TestServerOptions::forStorage($this->sharedStorage())->setLogger($logger);
        $options->getPasswordConfig()->setStorage(PasswordStorage::clear());

        $this->startOnFiber($options);

        self::assertContains(
            ServerEvent::CleartextPasswordStorage->value,
            $logger->events(),
        );
    }

    public function test_starting_with_a_scheme_below_the_credential_minimum_warns(): void
    {
        $logger = new RecordingLogger();
        $options = TestServerOptions::forStorage($this->sharedStorage())->setLogger($logger);
        $options->getPasswordConfig()->setStorage(PasswordStorage::bcrypt(4));

        $this->startOnFiber($options);

        self::assertContains(
            ConfigRefusesCredentialsReason::HashBelowFloor->value,
            $logger->valuesOf(
                ServerEvent::ConfigRefusesCredentials,
                EventContext::REASON,
            ),
        );
    }

    public function test_a_manager_password_under_a_supported_scheme_is_accepted(): void
    {
        $container = $this->startOnFiber(
            TestServerOptions::forStorage($this->sharedStorage())
                ->setInitialSettings(
                    TestServerOptions::withoutPolicy()->setManagerPassword(AuthOptionGroup::managerPassword()),
                ),
        );

        self::assertInstanceOf(
            ServerProtocolFactory::class,
            $container->get(ServerProtocolFactoryInterface::class),
        );
    }

    public function test_starting_builds_the_servers_own_configuration_tree(): void
    {
        $database = ThrowawaySqliteDatabase::create();

        try {
            self::assertTrue(
                $this->startOnFiber(TestServerOptions::forStorage($database->config()))
                    ->get(ReadEntryInterface::class)
                    ->exists(ConfigDn::Root->dn()),
            );
        } finally {
            $database->drop();
        }
    }

    public function test_starting_with_entries_under_a_context_no_longer_declared_is_refused(): void
    {
        $database = ThrowawaySqliteDatabase::create();
        KeyedNamingContexts::in(Container::forServer(new ServerOptions(DatabaseConfig::forSqlite(
            $database->path,
            [
                'dc=example,dc=com',
                'o=other',
            ],
        ))))->get(WriteEntryInterface::class)->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=x,o=other'),
            new Attribute(
                'cn',
                'x',
            ),
        )));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(
            'Entries are stored under the naming context "o=other" that is no longer declared.',
        );

        try {
            $this->startOnFiber(new ServerOptions(DatabaseConfig::forSqlite(
                $database->path,
                ['dc=example,dc=com'],
            )));
        } finally {
            $database->drop();
        }
    }

    public function test_a_directory_session_tears_down_its_own_paged_searches(): void
    {
        $scope = $this->openConnectionScope($this->saslAndManagerContainer());
        $teardown = $scope->get(SessionTeardownInterface::class);

        self::assertSame(
            [
                $teardown,
                $teardown,
            ],
            [
                $scope->get(PagingSessions::class),
                $scope->get(HandlerContext::class)->pagingSessions,
            ],
        );
    }

    public function test_a_proxied_session_tears_down_its_own_upstream_session(): void
    {
        $scope = $this->openConnectionScope($this->proxyContainer());

        self::assertSame(
            $scope->get(ProxyUpstreamSession::class),
            $scope->get(SessionTeardownInterface::class),
        );
    }

    public function test_a_proxy_waits_on_its_upstream_the_way_its_runner_does_without_a_change_to_the_configured_options(): void
    {
        $ofRunner = $this->createStub(StreamWaiterInterface::class);
        $configured = $this->createStub(StreamWaiterInterface::class);
        $sockets = $this->createMock(SocketRuntimeInterface::class);
        $sockets
            ->method('streamWaiter')
            ->willReturn($ofRunner);
        $options = new ProxyOptions(new ProxyServerOptions());
        $options->getClientOptions()->setStreamWaiter($configured);
        $upstream = $this->openConnectionScope(Container::forProxy(
            $options,
            [SocketRuntimeInterface::class => $sockets],
        ))->get(LdapClient::class);

        self::assertSame(
            [
                $ofRunner,
                $configured,
            ],
            [
                $upstream->getOptions()->getStreamWaiter(),
                $options->getClientOptions()->getStreamWaiter(),
            ],
        );
    }

    public function test_a_uid_value_is_held_once_by_a_proxy_and_three_times_by_a_directory_on_any_storage(): void
    {
        $value = 'cn=' . substr(
            str_repeat(
                'AbCdEfGh',
                126,
            ),
            0,
            1_000,
        ) . ",dc=x#'0101'B";
        $request = new LdapMessageRequest(
            2,
            Operations::search(Filters::equal(
                'uniqueMember',
                $value,
            ))->base('dc=x'),
        );
        $sizes = array_map(
            static fn(Container $container): int => $container->get(HeldRequestSize::class)->of(
                $request,
                1_100,
                10,
                4_000,
            ),
            [
                Container::forProxy(new ProxyOptions(new ProxyServerOptions())),
                Container::forServer(new ServerOptions(TestServerOptions::database(new InMemoryStorageConfig()))),
                Container::forServer(new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite(':memory:')))),
            ],
        );

        $copy = HeapAllocation::ofString(strlen($value) + 7);
        $plan = 10 * 120 + 1_024;

        self::assertSame(
            [
                4_000 + $copy,
                4_000 + 3 * $copy + $plan,
                4_000 + 3 * $copy + $plan + HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF,
            ],
            $sizes,
        );
    }

    public function test_a_credential_mapper_given_in_php_wins_over_the_stored_mapping(): void
    {
        $custom = $this->createMock(ExternalCredentialMapperInterface::class);
        $mapped = TestServerOptions::defaults();
        $mapped->getInitialSettings()->setAuth(new AuthSettings(certificateMapping: new CertificateMapping(
            CertificateName::Email,
            'mail',
        )));

        self::assertSame(
            [
                SubjectDnCredentialMapper::class,
                AttributeCredentialMapper::class,
                $custom::class,
            ],
            array_map(
                fn(ServerOptions $options): string => $this->openConnectionScope($this->containerFor($options))
                    ->get(ExternalCredentialMapperInterface::class)::class,
                [
                    TestServerOptions::defaults(),
                    $mapped,
                    (clone $mapped)->setExternalCredentialMapper($custom),
                ],
            ),
        );
    }

    public function test_a_proxy_container_serves_the_auth_settings_of_its_own_options(): void
    {
        $options = (new ProxyServerOptions())
            ->setRequireAuthentication(false)
            ->setAllowAnonymous(true)
            ->setRequireConfidentiality(ConfidentialityRequirement::CredentialBind);

        self::assertEquals(
            new AuthSettings(
                requireAuthentication: false,
                allowAnonymous: true,
                requireConfidentiality: ConfidentialityRequirement::CredentialBind,
                saslMechanisms: [],
            ),
            Container::forProxy(new ProxyOptions($options))->get(AuthSettings::class),
        );
    }

    public function test_a_proxy_container_uses_the_server_protocol_factory(): void
    {
        $container = Container::forProxy(new ProxyOptions(new ProxyServerOptions()));

        self::assertInstanceOf(
            ServerProtocolFactory::class,
            $container->get(ServerProtocolFactoryInterface::class),
        );
    }

    /**
     * @param class-string $class
     */
    #[DataProvider('proxyConnectionServiceDataProvider')]
    public function test_a_proxy_connection_scope_builds_one_instance_of_a_connection_service(string $class): void
    {
        $scope = $this->openConnectionScope($this->proxyContainer());

        self::assertSame(
            $scope->get($class),
            $scope->get($class),
        );
    }

    /**
     * @param class-string $class
     */
    #[DataProvider('proxyConnectionServiceDataProvider')]
    public function test_each_proxy_connection_scope_builds_its_own_connection_services(string $class): void
    {
        $container = $this->proxyContainer();

        self::assertNotSame(
            $this->openConnectionScope($container)->get($class),
            $this->openConnectionScope($container)->get($class),
        );
    }

    /**
     * @param class-string $class
     */
    #[DataProvider('proxyConnectionServiceDataProvider')]
    public function test_a_proxy_connection_service_is_refused_outside_a_connection_scope(string $class): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('is connection scoped');

        $this->proxyContainer()->get($class);
    }

    public function test_a_server_and_a_proxy_container_resolve_the_request_decoder(): void
    {
        self::assertInstanceOf(
            RequestMessageDecoder::class,
            $this->subject->get(RequestMessageDecoder::class),
        );
        self::assertInstanceOf(
            RequestMessageDecoder::class,
            Container::forProxy(new ProxyOptions(new ProxyServerOptions()))->get(RequestMessageDecoder::class),
        );
    }

    public function test_a_client_container_resolves_the_response_decoder(): void
    {
        self::assertInstanceOf(
            ResponseMessageDecoder::class,
            Container::forClient(new ClientOptions())->get(ResponseMessageDecoder::class),
        );
    }

    public function test_a_proxy_is_refused_when_it_requires_an_upstream_that_cannot_be_encrypted(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $container = Container::forProxy(new ProxyOptions(
            serverOptions: new ProxyServerOptions(),
            requireUpstreamConfidentiality: true,
        ));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The upstream connection is not encrypted.');

        $container->get(ServerInitialization::class)->start();
    }

    public function test_a_proxy_that_asks_for_client_certificates_is_refused_without_a_ca_file(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $container = Container::forProxy(new ProxyOptions(
            (new ProxyServerOptions())
                ->setNetworkConfig((new NetworkConfig())->setClientCertificates(ClientCertificates::Optional)),
        ));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Client certificates cannot be verified.');

        $container->get(ServerInitialization::class)->start();
    }

    public function test_a_proxy_requiring_upstream_confidentiality_starts_with_an_upstream_using_start_tls(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $container = Container::forProxy(new ProxyOptions(
            serverOptions: new ProxyServerOptions(),
            useStartTls: true,
            requireUpstreamConfidentiality: true,
        ));

        $container->get(ServerInitialization::class)->start();

        self::assertInstanceOf(
            ServerProtocolFactory::class,
            $container->get(ServerProtocolFactoryInterface::class),
        );
    }

    /**
     * @return array<array{class-string}>
     */
    public static function clientDependenciesDataProvider(): array
    {
        return [
            [ClientProtocolHandler::class],
            [ClientQueueInstantiator::class],
            [ClientProtocolHandlerFactory::class],
            [SocketPool::class],
            [RootDseLoader::class],
        ];
    }

    /**
     * Services a second consumer must not get its own copy of.
     *
     * @return array<array{class-string}>
     */
    public static function sharedSingletonDataProvider(): array
    {
        return [
            [ReadEntryInterface::class],
            [ListEntryInterface::class],
            [WriteEntryInterface::class],
            [TransactionalWriteInterface::class],
            [DerivedResolver::class],
            [SchemaValidator::class],
        ];
    }

    /**
     * Services holding a connection's state, or composed from one.
     *
     * @return array<array{class-string}>
     */
    public static function connectionServiceDataProvider(): array
    {
        return [
            [ServerAuthorization::class],
            [RequestLimits::class],
            [IdentityShare::class],
            [HeldResponses::class],
            [RequestArrival::class],
            [EventLogger::class],
            [ServerQueue::class],
            [DecodeFailureResponder::class],
            [SessionEndPolicy::class],
            [AnonymousBind::class],
            [ResponseWriter::class],
            [SignalPoller::class],
            [RequestValidationMiddleware::class],
            [ConnectionProtection::class],
            [ConfidentialityMiddleware::class],
            [ReplicationConfidentiality::class],
            [NodeAdmission::class],
            [ReplicationConfidentialityMiddleware::class],
            [RequestDispatcher::class],
            [SessionEnding::class],
            [SessionCloser::class],
            [ServerProtocolHandler::class],
            [SessionTeardownInterface::class],
            [PasswordPolicyContext::class],
            [PasswordPolicyBindStrategyInterface::class],
            [AccountChangeReporter::class],
            [BindOutcomeReporter::class],
            [PasswordPolicyBindGuard::class],
            [PasswordPolicyChangeGuard::class],
            [AccountLockWriteHandler::class],
            [PasswordPolicyWriteHandler::class],
            [PasswordPolicyAwareAuthenticator::class],
            [EntryAuthenticatorInterface::class],
            [PasswordAuthenticator::class],
            [CredentialPolicyGateInterface::class],
            [CredentialGatedBindNameResolver::class],
            [HeldPasswordBindNameResolver::class],
            [AuthzIdResolver::class],
            [ManagerElevation::class],
            [SimpleBind::class],
            [SaslBindPolicyEnforcer::class],
            [MechanismOptionsBuilderFactory::class],
            [SaslExchange::class],
            [SaslAuthorizer::class],
            [SaslBind::class],
            [Authenticator::class],
            [DispatchAuthorizer::class],
            [HandlerContext::class],
            [ProtocolHandlerProvider::class],
            [PasswordPolicyRequestMiddleware::class],
            [BindMiddleware::class],
            [AuthorizationResolutionMiddleware::class],
            [OperationAuthorizationMiddleware::class],
            [OperationAuditMiddleware::class],
            [ResponseWriterMiddleware::class],
            [MiddlewareChain::class],
        ];
    }

    /**
     * Services holding a proxied connection's state, or composed from one.
     *
     * @return array<array{class-string}>
     */
    public static function proxyConnectionServiceDataProvider(): array
    {
        return [
            [ServerAuthorization::class],
            [RequestLimits::class],
            [IdentityShare::class],
            [HeldResponses::class],
            [RequestArrival::class],
            [EventLogger::class],
            [ServerQueue::class],
            [DecodeFailureResponder::class],
            [SessionEndPolicy::class],
            [AnonymousBind::class],
            [ResponseWriter::class],
            [SignalPoller::class],
            [RequestValidationMiddleware::class],
            [ConnectionProtection::class],
            [ConfidentialityMiddleware::class],
            [BindMiddleware::class],
            [RequestDispatcher::class],
            [SessionEnding::class],
            [SessionCloser::class],
            [ServerProtocolHandler::class],
            [LdapClient::class],
            [ProxyUpstreamSession::class],
            [SessionTeardownInterface::class],
            [SimpleBind::class],
            [Authenticator::class],
            [DispatchAuthorizer::class],
            [ProxyBindResetMiddleware::class],
            [AuthorizationResolutionMiddleware::class],
            [ProxyRequestPipeline::class],
            [MiddlewareChain::class],
        ];
    }

    /**
     * @return array<string, array{ServerOptions}>
     */
    public static function connectionOptionsDataProvider(): array
    {
        return [
            'defaults' => [TestServerOptions::defaults()],
            'password policy' => [new ServerOptions(
                databaseConfig: TestServerOptions::database(TestServerOptions::transientStorage()),
                initialSettings: (new InitialSettings())->setPasswordPolicy(new PasswordPolicy()),
            )],
            'sasl plain' => [TestServerOptions::withSaslMechanisms(SaslMechanism::Plain)],
            'sasl external' => [TestServerOptions::withSaslMechanisms(SaslMechanism::External)
                ->setNetworkConfig((new NetworkConfig())->setClientCertificates(ClientCertificates::Required))],
            'manager' => [TestServerOptions::withManagerPassword('{SHA}aGFzaA==')],
            'monitor' => [TestServerOptions::defaults()->setMonitorEnabled(true)],
            'replica' => [(new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite(':memory:'))))
                ->setReplicationConfig(TestServerOptions::replicaRole())],
        ];
    }

    /**
     * @return array<array{class-string}>
     */
    public static function serverDependenciesDataProvider(): array
    {
        return [
            [ServerProtocolFactory::class],
            [BindNameResolverInterface::class],
            [GroupClosureInterface::class],
            [SocketServerFactory::class],
            [MetricsRecorderInterface::class],
            [MetricsSnapshotProvider::class],
            [StoredMetricsRecorder::class],
            [SleeperInterface::class],
            [PasswordPolicyResolver::class],
            [LdapImporter::class],
            [DerivedResolver::class],
            [SchemaValidator::class],
            [OperationalAttributeGenerator::class],
            [SearchLimitResolver::class],
            [AssertionEvaluator::class],
            [MetricsResponseInterceptor::class],
            [MetricsMiddleware::class],
            [CriticalControlMiddleware::class],
            [AssertionMiddleware::class],
            [ValueSizeMiddleware::class],
            [ValueSizeLimits::class],
            [AttributeTypeCanonicalizationMiddleware::class],
            [ResourceLimitMiddleware::class],
            [TargetDnSyntaxMiddleware::class],
            [ProtocolHandlerFactoryMap::class],
        ];
    }

    public function test_the_sleeper_is_blocking_under_the_default_pcntl_runner(): void
    {
        self::assertInstanceOf(
            BlockingSleeper::class,
            $this->subject->get(SleeperInterface::class),
        );
    }

    /**
     * @param class-string $class
     */
    #[DataProvider('clientDependenciesDataProvider')]
    public function test_it_builds_the_client_dependencies(
        string $class,
    ): void {
        self::assertInstanceOf(
            $class,
            $this->clientContainer()->get($class),
        );
    }

    /**
     * @param class-string $class
     */
    #[DataProvider('serverDependenciesDataProvider')]
    public function test_it_builds_the_server_dependencies(
        string $class,
    ): void {
        self::assertInstanceOf(
            $class,
            $this->subject->get($class),
        );
    }

    public function test_it_should_make_the_default_ServerRunner(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        // Shared storage, since the forking runner refuses anything a fork would not carry.
        $container = $this->containerFor(TestServerOptions::forStorage($this->sharedStorage()));

        self::assertInstanceOf(
            ServerRunnerInterface::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_the_metrics_recorder_is_a_no_op_when_monitor_is_disabled(): void
    {
        self::assertInstanceOf(
            NullMetricsRecorder::class,
            $this->subject->get(MetricsRecorderInterface::class),
        );
    }

    public function test_the_metrics_recorder_is_the_stored_recorder_when_monitor_is_enabled(): void
    {
        $container = $this->containerFor((TestServerOptions::defaults())->setMonitorEnabled(true));

        self::assertInstanceOf(
            StoredMetricsRecorder::class,
            $container->get(MetricsRecorderInterface::class),
        );
    }

    public function test_the_metrics_are_stored_in_process_memory_under_pcntl(): void
    {
        $container = $this->containerFor(TestServerOptions::defaults());

        self::assertInstanceOf(
            ArrayMetricsStore::class,
            $container->get(MetricsStoreInterface::class),
        );
    }

    public function test_the_metrics_are_stored_in_a_shared_table_under_swoole(): void
    {
        $this->requireSwoole();

        $container = $this->containerFor(
            (TestServerOptions::defaults())->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole)),
        );

        self::assertInstanceOf(
            SwooleTableMetricsStore::class,
            $container->get(MetricsStoreInterface::class),
        );
    }

    public function test_the_metrics_recorder_chains_a_user_recorder_when_one_is_set(): void
    {
        $container = $this->containerFor(
            (TestServerOptions::defaults())
                ->setMonitorEnabled(true)
                ->setMetricsRecorder($this->createStub(MetricsRecorderInterface::class)),
        );

        self::assertInstanceOf(
            MetricsRecorderChain::class,
            $container->get(MetricsRecorderInterface::class),
        );
    }

    public function test_the_snapshot_provider_is_the_live_recorder_under_swoole(): void
    {
        $this->requireSwoole();

        $container = $this->containerFor(
            (TestServerOptions::defaults())
                ->setMonitorEnabled(true)
                ->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole)),
        );

        self::assertSame(
            $container->get(MetricsRecorderInterface::class),
            $container->get(MetricsSnapshotProvider::class),
        );
    }

    public function test_a_forked_task_flushes_its_metrics_through_the_rollup_when_monitor_is_enabled(): void
    {
        $container = $this->containerFor((TestServerOptions::defaults())->setMonitorEnabled(true));

        self::assertSame(
            $container->get(MetricsRollupCoordinator::class),
            $container->get(MetricsFlushInterface::class),
        );
    }

    public function test_metrics_are_not_flushed_when_monitor_is_disabled(): void
    {
        self::assertInstanceOf(
            NoMetricsFlush::class,
            $this->subject->get(MetricsFlushInterface::class),
        );
    }

    public function test_metrics_are_not_flushed_under_swoole(): void
    {
        $this->requireSwoole();

        $container = $this->containerFor(
            (TestServerOptions::defaults())
                ->setMonitorEnabled(true)
                ->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole)),
        );

        self::assertInstanceOf(
            NoMetricsFlush::class,
            $container->get(MetricsFlushInterface::class),
        );
    }

    public function test_the_snapshot_provider_is_file_based_under_pcntl(): void
    {
        $container = $this->containerFor((TestServerOptions::defaults())->setMonitorEnabled(true));

        self::assertInstanceOf(
            FileSnapshotProvider::class,
            $container->get(MetricsSnapshotProvider::class),
        );
    }

    public function test_the_pcntl_runner_builds_with_journaling_and_retention_configured(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $container = $this->containerFor($this->journalingOptions());

        self::assertInstanceOf(
            ServerRunnerInterface::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_the_swoole_runner_builds_with_a_retention_sweeper(): void
    {
        $this->requireSwoole();

        $container = $this->containerFor(
            $this->journalingOptions()->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole)),
        );

        self::assertInstanceOf(
            ServerRunnerInterface::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_a_journaling_directory_sweeps_its_journal_periodically(): void
    {
        self::assertSame(
            [RetentionSweeper::TASK_NAME],
            array_column(
                $this->containerFor($this->journalingOptions())
                    ->get(PeriodicTasks::class)
                    ->tasks,
                'name',
            ),
        );
    }

    public function test_a_directory_without_a_journal_has_no_background_tasks(): void
    {
        self::assertSame(
            [[], []],
            [
                $this->subject->get(PeriodicTasks::class)->tasks,
                $this->subject->get(LongLivedTasks::class)->tasks,
            ],
        );
    }

    public function test_a_proxy_starts_and_builds_its_runner(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $container = $this->proxyContainerFor(new ProxyServerOptions());

        $container->get(ServerInitialization::class)->start();

        self::assertInstanceOf(
            PcntlServerRunner::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_each_directory_client_holds_only_its_socket_when_the_server_reads_through_query_workers(): void
    {
        $container = $this->containerFor(
            (new ServerOptions(TestServerOptions::database(PdoConfig::forMysql(
                'mysql:host=127.0.0.1;dbname=ldap',
                'ldap',
                'secret',
            ))))->setRunnerConfig(RunnerConfig::forFiber()),
        );

        self::assertSame(
            1,
            $container->get(ProcessTraits::class)->descriptorsPerClient,
        );
    }

    public function test_each_proxy_client_holds_its_socket_and_its_upstream_connection_on_any_worker(): void
    {
        self::assertEquals(
            new ProcessTraits(
                supportsMultipleWorkers: true,
                descriptorsPerClient: 2,
                socketsPerClient: 2,
            ),
            $this->proxyContainer()->get(ProcessTraits::class),
        );
    }

    #[DataProvider('proxyCeilingProvider')]
    public function test_the_streams_a_process_can_wait_on_limit_the_clients_of_a_proxy(
        bool $isWindows,
        int $expected,
    ): void {
        $sockets = $this->createMock(SocketRuntimeInterface::class);
        $sockets
            ->method('watchableStreams')
            ->willReturn(1_024);
        $php = $this->createMock(PhpRuntime::class);
        $php
            ->method('isWindows')
            ->willReturn($isWindows);
        $container = Container::forProxy(
            new ProxyOptions(new ProxyServerOptions()),
            [
                SocketRuntimeInterface::class => $sockets,
                PhpRuntime::class => $php,
            ],
        );

        self::assertSame(
            $expected,
            $container->get(ConnectionCeiling::class)->applyTo(5_000),
        );
    }

    /**
     * @return iterable<string, array{bool, int}>
     */
    public static function proxyCeilingProvider(): iterable
    {
        yield 'each client takes two where open streams count' => [
            false,
            480,
        ];
        yield 'each client takes one where only streams waited on now count' => [
            true,
            1_018,
        ];
    }

    public function test_a_proxy_has_no_background_tasks(): void
    {
        $container = Container::forProxy(new ProxyOptions(new ProxyServerOptions()));

        self::assertSame(
            [[], []],
            [
                $container->get(PeriodicTasks::class)->tasks,
                $container->get(LongLivedTasks::class)->tasks,
            ],
        );
    }

    public function test_a_single_worker_builds_the_one_process_coroutine_runner(): void
    {
        $this->requireSwoole();

        $container = $this->containerFor(
            (TestServerOptions::defaults())->setRunnerConfig(new RunnerConfig(
                RunnerMode::Swoole,
                1,
            )),
        );

        self::assertInstanceOf(
            SwooleServerRunner::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_the_swoole_runner_is_refused_without_the_swoole_extension(): void
    {
        $this->requireMissingExtension('swoole');

        $container = $this->containerFor(
            (TestServerOptions::defaults())->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole)),
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessageMatches('/Swoole extension/');

        $container->get(ServerInitialization::class)->start();
    }

    public function test_the_pcntl_runner_is_refused_without_process_control(): void
    {
        $this->requireMissingExtension(
            'pcntl',
            'posix',
        );

        $container = $this->containerFor(TestServerOptions::defaults());

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessageMatches('/pcntl and posix extensions/');

        $container->get(ServerInitialization::class)->start();
    }

    public function test_the_swoole_runner_is_refused_when_client_certificate_validation_is_on(): void
    {
        $this->requireSwoole();

        $container = $this->containerFor(
            (TestServerOptions::defaults())
                ->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole))
                ->setNetworkConfig((new NetworkConfig())->setClientCertificates(ClientCertificates::Required)),
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The Swoole runner cannot verify client certificates.');

        $container->get(ServerInitialization::class)->start();
    }

    public function test_the_pcntl_runner_accepts_client_certificate_validation(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $container = $this->containerFor(
            TestServerOptions::forStorage($this->sharedStorage())
                ->setNetworkConfig(
                    (new NetworkConfig())
                        ->setClientCertificates(ClientCertificates::Required)
                        ->setSslCaCert(TestCertificate::CA),
                ),
        );
        $container->get(ServerInitialization::class)->start();

        self::assertInstanceOf(
            PcntlServerRunner::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_a_server_that_asks_for_client_certificates_is_refused_without_a_ca_file(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $container = $this->containerFor(
            TestServerOptions::defaults()
                ->setNetworkConfig((new NetworkConfig())->setClientCertificates(ClientCertificates::Optional)),
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Client certificates cannot be verified.');

        $container->get(ServerInitialization::class)->start();
    }

    public function test_several_workers_build_the_pooled_runner_for_shared_storage(): void
    {
        $this->requireSwoole();

        $container = $this->containerFor(
            (new ServerOptions(TestServerOptions::database($this->sharedStorage())))
                ->setRunnerConfig(new RunnerConfig(
                    RunnerMode::Swoole,
                    4,
                )),
        );

        self::assertInstanceOf(
            PooledServerRunner::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_several_workers_on_macos_warn_at_startup_that_one_of_them_takes_every_connection(): void
    {
        $this->requireSwoole();
        $logger = new RecordingLogger();

        $this->containerFor(
            (new ServerOptions(TestServerOptions::database($this->sharedStorage())))
                ->setRunnerConfig(RunnerConfig::forSwoole(4))
                ->setLogger($logger),
            osFamily: 'Darwin',
        )->get(ServerInitialization::class)->start();

        self::assertContains(
            [
                LogLevel::WARNING,
                ConcurrencyLimitReason::ConnectionsNotSpread->value,
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_several_workers_on_linux_do_not_warn_at_startup_about_spreading_connections(): void
    {
        $this->requireSwoole();
        $logger = new RecordingLogger();

        $this->containerFor(
            (new ServerOptions(TestServerOptions::database($this->sharedStorage())))
                ->setRunnerConfig(RunnerConfig::forSwoole(4))
                ->setLogger($logger),
            osFamily: 'Linux',
        )->get(ServerInitialization::class)->start();

        self::assertNotContains(
            [
                LogLevel::WARNING,
                ConcurrencyLimitReason::ConnectionsNotSpread->value,
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_several_workers_are_clamped_to_one_process_for_in_memory_storage(): void
    {
        $this->requireSwoole();
        $logger = new RecordingLogger();

        $container = $this->containerFor(
            (TestServerOptions::defaults())
                ->setLogger($logger)
                ->setRunnerConfig(new RunnerConfig(
                    RunnerMode::Swoole,
                    4,
                )),
        );
        $container->get(ServerInitialization::class)->start();

        self::assertInstanceOf(
            SwooleServerRunner::class,
            $container->get(ServerRunnerInterface::class),
        );
        self::assertSame(
            [[LogLevel::WARNING, ConcurrencyLimitReason::StorageNotShareable->value]],
            $this->concurrencyLimitsRecorded($logger),
        );
        self::assertSame(
            [4],
            array_column(
                array_column(
                    $logger->records,
                    'context',
                ),
                'requested_workers',
            ),
        );
    }

    public function test_several_workers_are_clamped_to_one_process_on_a_unix_socket(): void
    {
        $this->requireSwoole();

        $container = $this->containerFor(
            new ServerOptions(
                TestServerOptions::database($this->sharedStorage()),
                (new NetworkConfig())->setTransport('unix'),
                runnerConfig: RunnerConfig::forSwoole(4),
            ),
        );

        self::assertInstanceOf(
            SwooleServerRunner::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_the_fiber_runner_starts_and_warns_of_the_clients_it_can_wait_on(): void
    {
        $logger = new RecordingLogger();
        $container = Container::forServer(
            TestServerOptions::defaults()
                ->setLogger($logger)
                ->setRunnerConfig(RunnerConfig::forFiber()),
            [EventLoop::class => EventLoop::create(PollerType::Select)],
        );
        $container->get(ServerInitialization::class)->start();

        self::assertInstanceOf(
            FiberServerRunner::class,
            $container->get(ServerRunnerInterface::class),
        );
        self::assertContains(
            [LogLevel::WARNING, ConcurrencyLimitReason::WatchedStreamLimit->value],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_the_fiber_runner_starts_a_proxy(): void
    {
        $container = $this->proxyContainerFor(new ProxyServerOptions(runnerConfig: RunnerConfig::forFiber()));
        $container->get(ServerInitialization::class)->start();

        self::assertInstanceOf(
            FiberServerRunner::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_a_proxy_on_a_unix_socket_is_clamped_to_one_process_and_says_why(): void
    {
        $this->requireSwoole();
        $logger = new RecordingLogger();

        $container = $this->proxyContainerFor(
            (new ProxyServerOptions(
                (new NetworkConfig())->setTransport('unix'),
                RunnerConfig::forSwoole(4),
            ))->setLogger($logger),
        );
        $container->get(ServerInitialization::class)->start();

        self::assertSame(
            [
                [
                    LogLevel::WARNING,
                    ConcurrencyLimitReason::UnixSocket->value,
                ],
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
        self::assertInstanceOf(
            SwooleServerRunner::class,
            $container->get(ServerRunnerInterface::class),
        );
    }

    public function test_swoole_on_sqlite_warns_when_swoole_was_built_without_the_sqlite_hook(): void
    {
        $this->requireSwoole();
        if (defined('SWOOLE_HOOK_PDO_SQLITE')) {
            self::markTestSkipped('This Swoole build runs SQLite without blocking the worker.');
        }
        $logger = new RecordingLogger();

        $this->startOnSqlite(
            RunnerConfig::forSwoole(1),
            $logger,
        );

        self::assertSame(
            [
                [
                    LogLevel::WARNING,
                    ConcurrencyLimitReason::StorageBlocksWorker->value,
                ],
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_pcntl_on_sqlite_does_not_warn_about_blocking_the_worker(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $logger = new RecordingLogger();

        $this->startOnSqlite(
            RunnerConfig::forPcntl(),
            $logger,
        );

        self::assertSame(
            [],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_a_held_request_size_too_small_for_the_largest_request_warns_at_startup(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $logger = new RecordingLogger();
        $options = TestServerOptions::forStorage($this->sharedStorage())->setLogger($logger);
        $options->getNetworkConfig()->setMaxHeldRequestSize(1_000_000);

        $this->containerFor($options)->get(ServerInitialization::class)->start();

        self::assertSame(
            [
                [
                    LogLevel::WARNING,
                    ConcurrencyLimitReason::HeldRequestSize->value,
                ],
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_a_held_request_size_too_small_for_the_elements_of_the_largest_request_warns_at_startup(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $logger = new RecordingLogger();
        $options = TestServerOptions::forStorage($this->sharedStorage())->setLogger($logger);
        $options->getNetworkConfig()->setMaxHeldRequestSize(10_000_000);

        $this->containerFor($options)->get(ServerInitialization::class)->start();

        self::assertSame(
            [
                [
                    LogLevel::WARNING,
                    ConcurrencyLimitReason::HeldRequestSize->value,
                ],
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_a_held_request_size_without_a_request_size_limit_warns_at_startup(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $logger = new RecordingLogger();
        $options = TestServerOptions::forStorage($this->sharedStorage())->setLogger($logger);
        $options->getNetworkConfig()
            ->setMaxRequestSize(0)
            ->setMaxHeldRequestSize(10_000_000);

        $this->containerFor($options)->get(ServerInitialization::class)->start();

        self::assertSame(
            [
                [
                    LogLevel::WARNING,
                    ConcurrencyLimitReason::HeldRequestSize->value,
                ],
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_the_default_held_request_size_does_not_warn_at_startup(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $logger = new RecordingLogger();

        $this->containerFor(
            TestServerOptions::forStorage($this->sharedStorage())->setLogger($logger),
        )->get(ServerInitialization::class)->start();

        self::assertSame(
            [],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_no_memory_limit_warns_at_startup_that_the_held_request_size_is_fixed(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $logger = new RecordingLogger();

        $this->containerFor(
            TestServerOptions::forStorage($this->sharedStorage())->setLogger($logger),
            new MemoryLimit(null),
        )->get(ServerInitialization::class)->start();

        self::assertSame(
            [
                [
                    LogLevel::WARNING,
                    ConcurrencyLimitReason::NoMemoryLimit->value,
                ],
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_swoole_warns_at_startup_when_its_connections_can_need_more_than_its_memory_limit(): void
    {
        $this->requireSwoole();
        $logger = new RecordingLogger();
        $options = TestServerOptions::defaults()
            ->setLogger($logger)
            ->setRunnerConfig(new RunnerConfig(
                RunnerMode::Swoole,
                1,
            ));
        $options->getNetworkConfig()->setMaxConnections(50_000);

        $this->containerFor($options)->get(ServerInitialization::class)->start();

        self::assertContains(
            [
                LogLevel::WARNING,
                ConcurrencyLimitReason::MemoryLimit->value,
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_swoole_without_a_held_request_size_limit_warns_at_startup_about_its_memory_limit(): void
    {
        $this->requireSwoole();
        $logger = new RecordingLogger();
        $options = TestServerOptions::defaults()
            ->setLogger($logger)
            ->setRunnerConfig(new RunnerConfig(
                RunnerMode::Swoole,
                1,
            ));
        $options->getNetworkConfig()->setMaxHeldRequestSize(0);

        $this->containerFor($options)->get(ServerInitialization::class)->start();

        self::assertContains(
            [
                LogLevel::WARNING,
                ConcurrencyLimitReason::MemoryLimit->value,
            ],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    public function test_pcntl_does_not_warn_at_startup_about_its_connections_and_its_memory_limit(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $logger = new RecordingLogger();
        $options = TestServerOptions::forStorage($this->sharedStorage())->setLogger($logger);
        $options->getNetworkConfig()->setMaxConnections(50_000);

        $this->containerFor($options)->get(ServerInitialization::class)->start();

        self::assertSame(
            [],
            $this->concurrencyLimitsRecorded($logger),
        );
    }

    private function stampedFailure(
        BindFailureRecorder $recorder,
        DateTimeImmutable $existing,
    ): string {
        return implode(
            '',
            array_diff(
                $recorder->record(
                    new UserPasswordState(lockout: new LockoutState(failureTimes: [$existing])),
                    new PasswordPolicy(lockout: new PasswordLockoutRules(
                        enabled: true,
                        maxFailure: 5,
                    )),
                )->changes->changes[0]->getAttribute()->getValues(),
                [GeneralizedTime::formatWithFraction($existing)],
            ),
        );
    }

    private function stampedGraceLogin(
        BindSuccessRecorder $recorder,
        DateTimeImmutable $existing,
    ): string {
        $recorded = $recorder->record(
            new UserPasswordState(expiration: new ExpirationState(
                changedAt: (new DateTimeImmutable())->modify('-1 day'),
                graceUseTimes: [$existing],
            )),
            new PasswordPolicy(expiration: new PasswordExpirationRules(
                maxAge: 60,
                graceAuthnLimit: 5,
            )),
        );

        return implode(
            '',
            array_diff(
                $this->findChange(
                    $recorded->changes->changes,
                    PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
                )->getAttribute()->getValues(),
                [GeneralizedTime::formatWithFraction($existing)],
            ),
        );
    }

    private function clientContainer(): Container
    {
        $client = new LdapClient();

        return Container::forClient(
            $client->getOptions(),
            $client,
        );
    }

    /**
     * A path rather than ':memory:', since a forking runner refuses storage a fork would not carry.
     */
    private function sharedStorage(): PdoConfig
    {
        self::$sharedDatabase ??= ThrowawaySqliteDatabase::create();

        return self::$sharedDatabase->config();
    }

    private function journalingOptions(): ServerOptions
    {
        $options = TestServerOptions::forStorage($this->sharedStorage())
            ->setReplicationConfig(TestServerOptions::providerRole());
        $options->getInitialSettings()->setReplication(new ReplicationSettings(
            retention: new RetentionPolicy(maxRecords: 100),
        ));

        return $options;
    }

    /**
     * Building each long-lived task, as each start does, applies the read timeout.
     */
    private function resolveReplicaTasks(ConsumerConfig $consumer): void
    {
        $this->requireSwoole();
        $database = ThrowawaySqliteDatabase::create();

        try {
            $tasks = $this->containerFor((new ServerOptions(TestServerOptions::database($database->config())))
                ->setReplicationConfig(ReplicationConfig::forReplica(
                    new NodeId('replica'),
                    $consumer,
                ))
                ->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole)))
                ->get(LongLivedTasks::class);
            foreach ($tasks->tasks as $task) {
                ($task->make)();
            }
        } finally {
            $database->drop();
        }
    }

    /**
     * A fixed platform and fixed limits stand in for this machine's, keeping startup warnings independent of it.
     */
    private function containerFor(
        ServerOptions $options,
        MemoryLimit $memoryLimit = new MemoryLimit(1_073_741_824),
        string $osFamily = 'Linux',
    ): Container {
        return Container::forServer(
            $options,
            [
                SystemResources::class => new SystemResources(
                    openFileLimit: new OpenFileLimit(null),
                    memoryLimit: $memoryLimit,
                    osFamily: $osFamily,
                ),
            ],
        );
    }

    /**
     * Returns no more than three entries to each of the subjects.
     */
    private static function containerLimiting(RuleSubject ...$subjects): Container
    {
        $options = TestServerOptions::defaults();
        $options->getInitialSettings()
            ->setSearchLimits(new SearchLimitSettings(rules: [
                SearchLimitRule::for(
                    'three',
                    order: 10,
                    limits: new SearchLimits(maxSearchSize: 3),
                )->to(...$subjects),
            ]));

        return Container::forServer($options);
    }

    /**
     * Starts on the one runner every platform has.
     */
    private function startOnFiber(ServerOptions $options): Container
    {
        $container = $this->containerFor($options->setRunnerConfig(RunnerConfig::forFiber()));
        $container->get(ServerInitialization::class)->start();

        return $container;
    }

    private function openConnectionScope(Container $container): Container
    {
        return $container->forConnection(
            $this->createMock(Socket::class),
            new ConnectionContext(),
        );
    }

    private function saslAndManagerContainer(): Container
    {
        $options = TestServerOptions::withSaslMechanisms(SaslMechanism::Plain);
        $options->getInitialSettings()->setManagerPassword('{SHA}aGFzaA==');

        return $this->containerFor($options);
    }

    private function proxyContainer(): Container
    {
        return Container::forProxy(new ProxyOptions(new ProxyServerOptions()));
    }

    /**
     * A fixed platform and limits stand in for this machine's, as they do for a directory server.
     */
    private function proxyContainerFor(ProxyServerOptions $options): Container
    {
        return Container::forProxy(
            new ProxyOptions(
                serverOptions: $options,
                requireUpstreamConfidentiality: false,
            ),
            [
                SystemResources::class => new SystemResources(
                    openFileLimit: new OpenFileLimit(null),
                    memoryLimit: new MemoryLimit(1_073_741_824),
                    osFamily: 'Linux',
                ),
            ],
        );
    }

    private function startOnSqlite(
        RunnerConfig $runnerConfig,
        RecordingLogger $logger,
    ): void {
        $database = ThrowawaySqliteDatabase::create();

        try {
            $this->containerFor(
                (new ServerOptions(TestServerOptions::database($database->config())))
                    ->setRunnerConfig($runnerConfig)
                    ->setLogger($logger),
            )->get(ServerInitialization::class)->start();
        } finally {
            $database->drop();
        }
    }

    private static function allowsTheExtendedOperation(AccessControlInterface $accessControl): bool
    {
        try {
            $accessControl->authorizeExtendedOperation(
                BindToken::fromDn('cn=user,dc=foo,dc=bar'),
                self::EXTENDED_OPERATION_OID,
            );
        } catch (OperationException) {
            return false;
        }

        return true;
    }

    /**
     * @return list<array{string, mixed}>
     */
    private function concurrencyLimitsRecorded(RecordingLogger $logger): array
    {
        $recorded = [];

        foreach ($logger->records as $record) {
            if (($record['context'][EventContext::EVENT] ?? null) !== ServerEvent::ConcurrencyLimited->value) {
                continue;
            }
            $recorded[] = [
                $record['level'],
                $record['context'][EventContext::REASON] ?? null,
            ];
        }

        return $recorded;
    }
}
