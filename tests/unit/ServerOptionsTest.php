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

use Closure;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\Nis\AttributeTypeOid as NisAttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\ExternalCredentialMapperInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

final class ServerOptionsTest extends TestCase
{
    private ServerOptions $subject;

    protected function setUp(): void
    {
        $this->subject = TestServerOptions::defaults();
    }

    public function test_a_default_server_plays_no_replication_role(): void
    {
        self::assertFalse($this->subject->isReadOnly());
        self::assertNull($this->subject->getConsumerConfig());
        self::assertFalse($this->subject->getReplicationConfig()->isProvider());
        self::assertFalse($this->subject->getReplicationConfig()->isConsumer());
    }

    public function test_a_consumer_role_makes_the_server_read_only(): void
    {
        $config = new ConsumerConfig(new ClientOptions());
        $options = new ServerOptions(
            databaseConfig: TestServerOptions::database(PdoConfig::forSqlite(':memory:')),
            replicationConfig: ReplicationConfig::forReplica(
                new NodeId('edge1'),
                $config,
            ),
        );

        self::assertTrue($options->isReadOnly());
        self::assertSame(
            $config,
            $options->getConsumerConfig(),
        );
    }

    public function test_sasl_mechanisms_are_empty_by_default(): void
    {
        self::assertSame(
            [],
            $this->subject->getSaslMechanisms(),
        );
    }

    public function test_it_can_set_supported_sasl_mechanisms(): void
    {
        $this->subject->setSaslMechanisms(
            ServerOptions::SASL_PLAIN,
            ServerOptions::SASL_CRAM_MD5,
        );

        self::assertSame(
            [ServerOptions::SASL_PLAIN, ServerOptions::SASL_CRAM_MD5],
            $this->subject->getSaslMechanisms(),
        );
    }

    public function test_it_can_set_the_external_sasl_mechanism(): void
    {
        $this->subject->setSaslMechanisms(ServerOptions::SASL_EXTERNAL);

        self::assertSame(
            [ServerOptions::SASL_EXTERNAL],
            $this->subject->getSaslMechanisms(),
        );
    }

    public function test_external_credential_mapper_is_null_by_default(): void
    {
        self::assertNull($this->subject->getExternalCredentialMapper());
    }

    public function test_it_can_set_an_external_credential_mapper(): void
    {
        $mapper = $this->createMock(ExternalCredentialMapperInterface::class);

        $this->subject->setExternalCredentialMapper($mapper);

        self::assertSame(
            $mapper,
            $this->subject->getExternalCredentialMapper(),
        );
    }

    public function test_it_throws_for_an_unsupported_sasl_mechanism(): void
    {
        self::expectException(InvalidArgumentException::class);

        $this->subject->setSaslMechanisms('GSSAPI');
    }

    public function test_it_throws_for_any_unsupported_mechanism_in_the_list(): void
    {
        self::expectException(InvalidArgumentException::class);

        $this->subject->setSaslMechanisms(ServerOptions::SASL_PLAIN, 'GSSAPI');
    }

    public function test_monitor_is_disabled_by_default(): void
    {
        self::assertFalse($this->subject->isMonitorEnabled());
    }

    public function test_it_can_enable_the_monitor(): void
    {
        $this->subject->setMonitorEnabled(true);

        self::assertTrue($this->subject->isMonitorEnabled());
    }

    public function test_monitor_snapshot_path_is_unset_by_default(): void
    {
        self::assertNull($this->subject->getMonitorSnapshotPath());
    }

    public function test_a_provider_role_journals_without_the_journal_being_configured(): void
    {
        $this->subject->setReplicationConfig(TestServerOptions::providerRole());

        self::assertNotNull($this->subject->getChangeJournalConfig());
    }

    public function test_nothing_is_journaled_by_default(): void
    {
        self::assertNull($this->subject->getChangeJournalConfig());
    }

    public function test_a_journal_can_be_configured_without_a_replication_role(): void
    {
        $config = new ChangeJournalConfig();
        $this->subject->setChangeJournalConfig($config);

        self::assertSame(
            $config,
            $this->subject->getChangeJournalConfig(),
        );
        self::assertFalse($this->subject->getReplicationConfig()->isProvider());
    }

    public function test_it_can_override_the_network_config(): void
    {
        $config = NetworkConfig::withPort(1389);
        $this->subject->setNetworkConfig($config);

        self::assertSame(
            $config,
            $this->subject->getNetworkConfig(),
        );
    }

    public function test_it_can_set_the_monitor_snapshot_path(): void
    {
        $this->subject->setMonitorSnapshotPath('/tmp/monitor.json');

        self::assertSame(
            '/tmp/monitor.json',
            $this->subject->getMonitorSnapshotPath(),
        );
    }

    public function test_the_metrics_recorder_defaults_to_a_no_op(): void
    {
        self::assertInstanceOf(
            NullMetricsRecorder::class,
            $this->subject->getMetricsRecorder(),
        );
    }

    public function test_it_can_set_the_metrics_recorder(): void
    {
        $recorder = $this->createStub(MetricsRecorderInterface::class);
        $this->subject->setMetricsRecorder($recorder);

        self::assertSame(
            $recorder,
            $this->subject->getMetricsRecorder(),
        );
    }

    public function test_require_authentication_defaults_to_true(): void
    {
        self::assertTrue($this->subject->isRequireAuthentication());
    }

    public function test_it_can_disable_require_authentication(): void
    {
        $this->subject->setRequireAuthentication(false);

        self::assertFalse($this->subject->isRequireAuthentication());
    }

    public function test_allow_anonymous_defaults_to_false(): void
    {
        self::assertFalse($this->subject->isAllowAnonymous());
    }

    public function test_it_can_allow_anonymous(): void
    {
        $this->subject->setAllowAnonymous(true);

        self::assertTrue($this->subject->isAllowAnonymous());
    }

    public function test_dse_alt_server_is_null_by_default(): void
    {
        self::assertNull($this->subject->getDseAltServer());
    }

    public function test_it_can_set_dse_alt_server(): void
    {
        $this->subject->setDseAltServer('ldap://backup.example.com');

        self::assertSame(
            'ldap://backup.example.com',
            $this->subject->getDseAltServer(),
        );
    }

    public function test_dse_vendor_name_defaults_to_freedsx(): void
    {
        self::assertSame(
            'FreeDSx',
            $this->subject->getDseVendorName(),
        );
    }

    public function test_it_can_set_dse_vendor_name(): void
    {
        $this->subject->setDseVendorName('Acme');

        self::assertSame(
            'Acme',
            $this->subject->getDseVendorName(),
        );
    }

    public function test_dse_vendor_version_is_null_by_default(): void
    {
        self::assertNull($this->subject->getDseVendorVersion());
    }

    public function test_it_can_set_dse_vendor_version(): void
    {
        $this->subject->setDseVendorVersion('1.0.0');

        self::assertSame(
            '1.0.0',
            $this->subject->getDseVendorVersion(),
        );
    }

    public function test_password_authenticator_is_null_by_default(): void
    {
        self::assertNull($this->subject->getPasswordAuthenticator());
    }

    public function test_it_can_set_password_authenticator(): void
    {
        $authenticator = $this->createMock(PasswordAuthenticatableInterface::class);

        $this->subject->setPasswordAuthenticator($authenticator);

        self::assertSame(
            $authenticator,
            $this->subject->getPasswordAuthenticator(),
        );
    }

    public function test_it_can_set_a_database_config(): void
    {
        $config = TestServerOptions::database(PdoConfig::forSqlite(':memory:'));

        $this->subject->setDatabaseConfig($config);

        self::assertSame(
            $config,
            $this->subject->getDatabaseConfig(),
        );
    }

    public function test_it_can_be_constructed_with_a_database_config(): void
    {
        $config = TestServerOptions::database(PdoConfig::forSqlite(':memory:'));

        self::assertSame(
            $config,
            (new ServerOptions($config))->getDatabaseConfig(),
        );
    }

    public function test_identity_resolver_searches_by_uid_by_default(): void
    {
        $resolver = $this->subject->getIdentityResolver();

        self::assertSame(
            'uid',
            $resolver instanceof AttributeSearchBindNameResolver
                ? $resolver->attribute()
                : null,
        );
    }

    public function test_it_can_set_identity_resolver(): void
    {
        $resolver = $this->createMock(BindNameResolverInterface::class);

        $this->subject->setIdentityResolver($resolver);

        self::assertSame(
            $resolver,
            $this->subject->getIdentityResolver(),
        );
    }

    public function test_logger_is_null_by_default(): void
    {
        self::assertNull($this->subject->getLogger());
    }

    public function test_it_can_set_logger(): void
    {
        $logger = $this->createMock(LoggerInterface::class);

        $this->subject->setLogger($logger);

        self::assertSame(
            $logger,
            $this->subject->getLogger(),
        );
    }

    public function test_the_runner_defaults_to_pcntl_on_a_single_worker(): void
    {
        self::assertSame(
            RunnerMode::Pcntl,
            $this->subject->getRunnerConfig()->getMode(),
        );
        self::assertSame(
            1,
            $this->subject->getRunnerConfig()->getWorkers(),
        );
    }

    public function test_it_can_set_the_runner(): void
    {
        $this->subject->setRunnerConfig(new RunnerConfig(RunnerMode::Swoole));

        self::assertSame(
            RunnerMode::Swoole,
            $this->subject->getRunnerConfig()->getMode(),
        );
        self::assertTrue($this->subject->isRunnerMode(RunnerMode::Swoole));
    }

    public function test_on_server_ready_is_null_by_default(): void
    {
        self::assertNull($this->subject->getOnServerReady());
    }

    public function test_it_can_set_on_server_ready(): void
    {
        $callback = static function (): void {};

        $this->subject->setOnServerReady($callback);

        self::assertSame(
            $callback,
            $this->subject->getOnServerReady(),
        );
    }

    public function test_the_search_limits_config_is_round_tripped(): void
    {
        $config = new SearchLimitsConfig(maxSearchSize: 500);

        $this->subject->setSearchLimitsConfig($config);

        self::assertSame(
            $config,
            $this->subject->getSearchLimitsConfig(),
        );
    }

    /**
     * @param Closure(ServerOptions): mixed $change
     * @param Closure(ServerOptions): mixed $read
     */
    #[DataProvider('sectionChangeProvider')]
    public function test_changing_a_section_of_a_clone_leaves_the_original_options_alone(
        Closure $change,
        Closure $read,
    ): void {
        $original = TestServerOptions::forStorage(PdoConfig::forSqlite(':memory:'))
            ->setReplicationConfig(TestServerOptions::providerRole());
        $before = $read($original);
        $clone = clone $original;

        $change($clone);

        self::assertSame(
            [$before, false],
            [$read($original), $read($clone) === $before],
        );
    }

    /**
     * @return iterable<string, array{Closure(ServerOptions): mixed, Closure(ServerOptions): mixed}>
     */
    public static function sectionChangeProvider(): iterable
    {
        yield 'search limits' => [
            static fn(ServerOptions $options): mixed => $options->getSearchLimitsConfig()->setMaxSearchSize(5),
            static fn(ServerOptions $options): mixed => $options->getSearchLimitsConfig()->getMaxSearchSize(),
        ];
        yield 'network' => [
            static fn(ServerOptions $options): mixed => $options->getNetworkConfig()->setMaxConnections(5),
            static fn(ServerOptions $options): mixed => $options->getNetworkConfig()->getMaxConnections(),
        ];
        yield 'runner' => [
            static fn(ServerOptions $options): mixed => $options->getRunnerConfig()->setWorkers(7),
            static fn(ServerOptions $options): mixed => $options->getRunnerConfig()->getWorkers(),
        ];
        yield 'schema' => [
            static fn(ServerOptions $options): mixed => $options->getSchemaConfig()->setMaxAttributeValues(5),
            static fn(ServerOptions $options): mixed => $options->getSchemaConfig()->getMaxAttributeValues(),
        ];
        yield 'password' => [
            static fn(ServerOptions $options): mixed => $options->getPasswordConfig()->setAllowPreHashedPasswords(true),
            static fn(ServerOptions $options): mixed => $options->getPasswordConfig()->isAllowPreHashedPasswords(),
        ];
        yield 'initial settings' => [
            static fn(ServerOptions $options): mixed => $options->getInitialSettings()->setManagerPassword('{SHA}aGFzaA=='),
            static fn(ServerOptions $options): mixed => $options->getInitialSettings()->getManagerPassword(),
        ];
        yield 'password hash limits' => [
            static fn(ServerOptions $options): mixed => $options->getPasswordConfig()
                ->getHashLimits()
                ->setBcryptCost(10),
            static fn(ServerOptions $options): mixed => $options->getPasswordConfig()
                ->getHashLimits()
                ->getBcryptCost(),
        ];
        yield 'replication provider' => [
            static fn(ServerOptions $options): mixed => $options->getReplicationConfig()
                ->getProvider()
                ?->setPollInterval(9.0),
            static fn(ServerOptions $options): mixed => $options->getReplicationConfig()
                ->getProvider()
                ?->getPollInterval(),
        ];
        yield 'naming contexts' => [
            static fn(ServerOptions $options): mixed => $options->getDatabaseConfig()
                ->setNamingContexts(['o=other']),
            static fn(ServerOptions $options): mixed => (string) ($options->getDatabaseConfig()
                ->getNamingContexts()[0] ?? ''),
        ];
        yield 'storage' => [
            static function (ServerOptions $options): void {
                $storage = $options->getDatabaseConfig()->getStorageConfig();

                if ($storage instanceof PdoConfig) {
                    $storage->setDsn('sqlite:/var/lib/other.sqlite');
                }
            },
            static function (ServerOptions $options): ?string {
                $storage = $options->getDatabaseConfig()->getStorageConfig();

                return $storage instanceof PdoConfig
                    ? $storage->getDsn()
                    : null;
            },
        ];
    }

    public function test_the_password_config_is_round_tripped(): void
    {
        $config = new PasswordConfig();

        $this->subject->setPasswordConfig($config);

        self::assertSame(
            $config,
            $this->subject->getPasswordConfig(),
        );
    }

    public function test_the_initial_settings_are_round_tripped(): void
    {
        $settings = new InitialSettings();

        $this->subject->setInitialSettings($settings);

        self::assertSame(
            $settings,
            $this->subject->getInitialSettings(),
        );
    }

    public function test_the_default_schema_ships_the_expected_schemas(): void
    {
        $schema = $this->subject->getSchema();

        self::assertNotNull($schema->getAttributeType(AttributeTypeOid::NAME_CN));
        self::assertNotNull($schema->getAttributeType(NisAttributeTypeOid::NAME_UID_NUMBER));
        self::assertNotNull($schema->getAttributeType(PasswordPolicyOid::NAME_PWD_MIN_LENGTH));
        self::assertNotNull($schema->getObjectClass(PasswordPolicyOid::NAME_PWD_POLICY));
    }

    /**
     * The password policy schema is unconditional, so the order configuration happens in cannot change it.
     */
    public function test_the_schema_carries_password_policy_whenever_a_policy_is_configured(): void
    {
        $this->subject->getSchema();
        $this->subject->getInitialSettings()
            ->setPasswordPolicy(new PasswordPolicy());

        self::assertNotNull(
            $this->subject->getSchema()
                ->getAttributeType(PasswordPolicyOid::NAME_PWD_CHANGED_TIME),
        );
    }

    public function test_a_custom_source_list_still_carries_password_policy(): void
    {
        $this->subject->getInitialSettings()
            ->setPasswordPolicy(new PasswordPolicy());
        $this->subject->getSchemaConfig()
            ->setSources(SchemaResource::Core, SchemaResource::PasswordPolicy);

        self::assertNotNull(
            $this->subject->getSchema()
                ->getAttributeType(PasswordPolicyOid::NAME_PWD_CHANGED_TIME),
        );
    }

    public function test_the_resolved_schema_is_reused_until_the_sources_change(): void
    {
        $first = $this->subject->getSchema();

        self::assertSame(
            $first,
            $this->subject->getSchema(),
        );

        $this->subject->getSchemaConfig()
            ->addSource(SchemaResource::Core);

        self::assertNotSame(
            $first,
            $this->subject->getSchema(),
        );
    }

    public function test_it_accepts_all_defined_mechanism_constants(): void
    {
        $this->subject->setSaslMechanisms(
            ServerOptions::SASL_PLAIN,
            ServerOptions::SASL_CRAM_MD5,
            ServerOptions::SASL_SCRAM_SHA_1,
            ServerOptions::SASL_SCRAM_SHA_224,
            ServerOptions::SASL_SCRAM_SHA_256,
            ServerOptions::SASL_SCRAM_SHA_384,
            ServerOptions::SASL_SCRAM_SHA_512,
            ServerOptions::SASL_SCRAM_SHA3_512,
        );

        self::assertCount(
            8,
            $this->subject->getSaslMechanisms(),
        );
    }

    public function test_it_refuses_a_channel_binding_scram_mechanism(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The SASL mechanism "SCRAM-SHA-256-PLUS" is not supported.');

        $this->subject->setSaslMechanisms('SCRAM-SHA-256-PLUS');
    }

    public function test_it_refuses_the_digest_md5_mechanism(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The SASL mechanism "DIGEST-MD5" is not supported.');

        $this->subject->setSaslMechanisms('DIGEST-MD5');
    }

    public function test_setting_administrators_after_reading_acl_rules_rebuilds_the_secure_default(): void
    {
        $before = $this->subject->getAclRules();

        $this->subject->setAdministrators(
            Subject::dn('uid=admin,dc=foo,dc=bar'),
        );

        self::assertNotSame(
            $before,
            $this->subject->getAclRules(),
        );
    }
}
