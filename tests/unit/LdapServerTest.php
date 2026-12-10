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
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Exception\LdifParseException;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Ldif\Output\StringLdifOutput;
use FreeDSx\Ldap\Ldif\Url\FileUrlResolver;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Export\DumpOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\Initialization\ServerInitialization;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use FreeDSx\Ldap\Server\ServerRunner\ServerRunnerInterface;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Journal\Audit\CapturingAuditSink;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\TempFileUrlTrait;

class LdapServerTest extends TestCase
{
    use RequiresExtensionsTrait;

    use TempFileUrlTrait;

    private const SEED_LDIF = <<<'LDIF'
        dn: dc=example,dc=com
        objectClass: top
        objectClass: domain
        dc: example

        dn: cn=foo,dc=example,dc=com
        objectClass: top
        objectClass: person
        cn: foo
        sn: Bar
        LDIF;

    private const MOVE_UNDER_NEWER_PARENT_LDIF = <<<'LDIF'
        dn: ou=later,dc=example,dc=com
        changetype: add
        objectClass: top
        objectClass: organizationalUnit
        ou: later

        dn: cn=foo,dc=example,dc=com
        changetype: modrdn
        newrdn: cn=foo
        deleteoldrdn: 0
        newsuperior: ou=later,dc=example,dc=com
        LDIF;

    private const SUBTREE_LDIF = <<<'LDIF'
        dn: ou=people,dc=example,dc=com
        objectClass: top
        objectClass: organizationalUnit
        ou: people

        dn: cn=child,ou=people,dc=example,dc=com
        objectClass: top
        objectClass: person
        cn: child
        sn: Child
        LDIF;

    private LdapServer $subject;

    private ServerOptions $options;

    private Container $container;

    private ServerRunnerInterface&MockObject $mockServerRunner;

    protected function setUp(): void
    {
        $this->mockServerRunner = $this->createMock(ServerRunnerInterface::class);

        $this->options = new ServerOptions(
            TestServerOptions::database(TestServerOptions::transientStorage()),
            networkConfig: NetworkConfig::withPort(33389),
        );

        $this->container = Container::forServer(
            $this->options,
            [
                ServerRunnerInterface::class => $this->mockServerRunner,
                ServerInitialization::class => $this->createStub(ServerInitialization::class),
            ],
        );
        $this->subject = new LdapServer(
            $this->options,
            $this->container,
        );
    }

    public function test_it_should_run_the_server(): void
    {
        $this->mockServerRunner
            ->expects(self::once())
            ->method('run');

        $this->subject->run();
    }

    public function test_the_schema_ddl_includes_the_substring_index_the_server_is_configured_with(): void
    {
        $server = new LdapServer(new ServerOptions(TestServerOptions::database(
            PdoConfig::forSqlite(':memory:')
                ->setSubstringIndexMode(SubstringIndexMode::Trigram),
        )));

        $ddl = $server->schemaDdl();

        self::assertStringContainsString(
            'CREATE TABLE IF NOT EXISTS entries',
            $ddl,
        );
        self::assertStringContainsString(
            'entry_attribute_trigrams',
            $ddl,
        );
    }

    public function test_the_schema_ddl_is_refused_for_storage_without_a_sql_schema(): void
    {
        $this->expectException(RuntimeException::class);

        $this->subject->schemaDdl();
    }

    public function test_running_initializes_the_server_before_its_runner_starts(): void
    {
        $initialization = $this->createMock(ServerInitialization::class);
        $runner = $this->createMock(ServerRunnerInterface::class);
        $calls = [];
        $initialization
            ->expects(self::once())
            ->method('start')
            ->willReturnCallback(static function () use (&$calls): void {
                $calls[] = 'start';
            });
        $runner
            ->expects(self::once())
            ->method('run')
            ->willReturnCallback(static function () use (&$calls): void {
                $calls[] = 'run';
            });
        $options = TestServerOptions::defaults();

        (new LdapServer(
            $options,
            Container::forServer(
                $options,
                [
                    ServerInitialization::class => $initialization,
                    ServerRunnerInterface::class => $runner,
                ],
            ),
        ))->run();

        self::assertSame(
            ['start', 'run'],
            $calls,
        );
    }

    #[DataProvider('nonPdoReplicaStorageDataProvider')]
    public function test_initialization_refuses_a_replica_on_non_pdo_storage(
        StorageConfigInterface $storageConfig,
        RunnerMode $runner,
    ): void {
        $this->requireRunnerExtensions($runner);
        $options = (new ServerOptions(
            TestServerOptions::database($storageConfig),
            networkConfig: NetworkConfig::withPort(33389),
        ))
            ->setReplicationConfig(ReplicationConfig::forReplica(new ConsumerConfig(new ClientOptions())))
            ->setRunnerConfig(new RunnerConfig($runner));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('A read-only replica requires PDO storage');

        Container::forServer($options)->get(ServerInitialization::class)->start();
    }

    #[DataProvider('unsharedStorageDataProvider')]
    public function test_initialization_refuses_unshared_storage_under_a_forking_runner(
        StorageConfigInterface $storageConfig,
    ): void {
        $this->requireRunnerExtensions(RunnerMode::Pcntl);
        $options = (new ServerOptions(
            TestServerOptions::database($storageConfig),
            networkConfig: NetworkConfig::withPort(33389),
        ))->setRunnerConfig(new RunnerConfig(RunnerMode::Pcntl));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The Pcntl runner forks per connection');

        Container::forServer($options)->get(ServerInitialization::class)->start();
    }

    /**
     * @return array<string, array{StorageConfigInterface, RunnerMode}>
     */
    public static function nonPdoReplicaStorageDataProvider(): array
    {
        return [
            'in-memory under pcntl' => [new InMemoryStorageConfig(), RunnerMode::Pcntl],
            'in-memory under swoole' => [new InMemoryStorageConfig(), RunnerMode::Swoole],
        ];
    }

    /**
     * @return array<string, array{StorageConfigInterface}>
     */
    public static function unsharedStorageDataProvider(): array
    {
        return [
            'in-memory' => [new InMemoryStorageConfig()],
            // Keyed on the config rather than the backend: an in-memory database belongs to one connection.
            'sqlite in-memory' => [PdoConfig::forSqlite(':memory:')],
        ];
    }

    public function test_it_does_not_throw_for_sasl_mechanisms_without_a_sasl_backend(): void
    {
        $this->mockServerRunner->method('run');

        $this->options->setSaslMechanisms(ServerOptions::SASL_PLAIN);

        $this->subject->run();

        $this->expectNotToPerformAssertions();
    }

    public function test_it_should_seed_entries_into_the_configured_storage(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        self::assertNotNull($this->storage()->find(new Dn('dc=example,dc=com')));
        $foo = $this->storage()->find(new Dn('cn=foo,dc=example,dc=com'));
        self::assertNotNull($foo);
        self::assertSame(
            ['Bar'],
            $foo->get('sn')?->getValues(),
        );
    }

    public function test_it_should_stamp_operational_attributes_on_seeded_entries(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        $foo = $this->storage()->find(new Dn('cn=foo,dc=example,dc=com'));

        self::assertNotNull($foo);
        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            $foo->get('entryUUID')?->getValues()[0] ?? '',
        );
        self::assertSame(
            'person',
            $foo->get('structuralObjectClass')?->getValues()[0],
        );
        self::assertSame(
            '',
            $foo->get('creatorsName')?->getValues()[0],
        );
    }

    public function test_it_should_record_the_creator_dn_when_seeding(): void
    {
        $this->subject->seed(
            new StringLdifLoader(self::SEED_LDIF),
            new SeedOptions(creatorDn: new Dn('cn=Importer,dc=example,dc=com')),
        );

        self::assertSame(
            'cn=Importer,dc=example,dc=com',
            $this->storage()->find(new Dn('cn=foo,dc=example,dc=com'))?->get('creatorsName')?->getValues()[0],
        );
    }

    public function test_it_should_seed_a_url_referenced_value_when_options_carry_a_resolver(): void
    {
        $url = $this->tempFileUrl('Bar');

        $this->subject->seed(
            new StringLdifLoader(
                "dn: dc=example,dc=com\nobjectClass: top\nobjectClass: domain\ndc: example\n"
                . "\n"
                . "dn: cn=foo,dc=example,dc=com\nobjectClass: top\nobjectClass: person\ncn: foo\nsn:< $url\n",
            ),
            new SeedOptions(urlResolver: new FileUrlResolver()),
        );

        self::assertSame(
            ['Bar'],
            $this->storage()->find(new Dn('cn=foo,dc=example,dc=com'))?->get('sn')?->getValues(),
        );
    }

    public function test_it_should_refuse_a_url_referenced_value_when_seeding_without_a_resolver(): void
    {
        $this->expectException(LdifParseException::class);
        $this->expectExceptionMessage('URL-referenced');

        $this->subject->seed(new StringLdifLoader(
            "dn: cn=foo,dc=example,dc=com\nobjectClass: person\ncn: foo\nsn:< file:///tmp/x\n",
        ));
    }

    public function test_it_should_reject_seeding_when_the_ldif_contains_change_records(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('only accepts content records');

        $this->subject->seed(new StringLdifLoader("dn: cn=any,dc=x\nchangetype: delete\n"));
    }

    public function test_a_change_record_refused_by_seeding_is_reported_at_its_ldif_line(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('(LDIF line 12)');

        $this->subject->seed(new StringLdifLoader(
            self::SEED_LDIF . "\n\ndn: cn=any,dc=example,dc=com\nchangetype: delete\n",
        ));
    }

    public function test_an_entry_refused_by_seeding_names_its_dn_and_ldif_line(): void
    {
        try {
            $this->subject->seed(new StringLdifLoader(
                self::SEED_LDIF . "\n\ndn: cn=nosn,dc=example,dc=com\nobjectClass: top\nobjectClass: person\ncn: nosn\n",
            ));
            self::fail('The entry missing its required attribute should have been refused.');
        } catch (RecordRefusedException $e) {
            self::assertSame(
                'cn=nosn,dc=example,dc=com',
                $e->getDn()->toString(),
            );
            self::assertSame(
                12,
                $e->getLdifLine(),
            );
            self::assertSame(
                ResultCode::OBJECT_CLASS_VIOLATION,
                $e->getCode(),
            );
            self::assertStringContainsString(
                '(entry "cn=nosn,dc=example,dc=com", LDIF line 12).',
                $e->getMessage(),
            );
        }
    }

    public function test_a_seed_batch_that_rolls_back_leaves_nothing_for_the_audit_sink(): void
    {
        $sink = new CapturingAuditSink();
        $options = (new ServerOptions(new DatabaseConfig(
            PdoConfig::forSqlite(':memory:'),
            ['dc=example,dc=com'],
        )))->setChangeJournalConfig(new ChangeJournalConfig(auditSink: $sink));
        $server = new LdapServer(
            $options,
            Container::forServer($options),
        );

        try {
            $server->seedEntries([
                $this->exampleDomain(),
                $this->exampleDomain(),
            ]);
            self::fail('The repeated entry should have been refused.');
        } catch (RecordRefusedException) {
        }
        $server->seedEntries([$this->exampleDomain()]);

        self::assertSame(
            [[1, 'dc=example,dc=com']],
            array_map(
                static fn(ChangeRecord $record): array => [
                    $record->seq,
                    $record->change->dn->toString(),
                ],
                $sink->written,
            ),
        );
    }

    public function test_an_entry_refused_by_seeding_entries_names_its_dn(): void
    {
        try {
            $this->subject->seedEntries([
                Entry::fromArray(
                    'dc=example,dc=com',
                    [
                        'objectClass' => ['top', 'domain'],
                        'dc' => ['example'],
                    ],
                ),
                Entry::fromArray(
                    'cn=nosn,dc=example,dc=com',
                    [
                        'objectClass' => ['top', 'person'],
                        'cn' => ['nosn'],
                    ],
                ),
            ]);
            self::fail('The entry missing its required attribute should have been refused.');
        } catch (RecordRefusedException $e) {
            self::assertNull($e->getLdifLine());
            self::assertStringContainsString(
                '(entry "cn=nosn,dc=example,dc=com").',
                $e->getMessage(),
            );
        }
    }

    public function test_a_change_record_refused_by_apply_changes_names_its_dn_and_ldif_line(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        try {
            $this->subject->applyChanges(new StringLdifLoader(
                "dn: cn=foo,dc=example,dc=com\nchangetype: delete\n\ndn: cn=ghost,dc=example,dc=com\nchangetype: delete\n",
            ));
            self::fail('Deleting a missing entry should have been refused.');
        } catch (RecordRefusedException $e) {
            self::assertSame(
                'cn=ghost,dc=example,dc=com',
                $e->getDn()->toString(),
            );
            self::assertSame(
                4,
                $e->getLdifLine(),
            );
            self::assertSame(
                ResultCode::NO_SUCH_OBJECT,
                $e->getCode(),
            );
        }
    }

    public function test_a_change_record_naming_a_malformed_dn_is_refused_with_invalid_dn_syntax(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::INVALID_DN_SYNTAX);

        $this->subject->applyChanges(new StringLdifLoader(
            "dn: cn=ghost,,dc=example,dc=com\nchangetype: delete\n",
        ));
    }

    public function test_it_should_apply_modify_changes_against_the_seeded_storage(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        $this->subject->applyChanges(new StringLdifLoader(
            "dn: cn=foo,dc=example,dc=com\nchangetype: modify\nreplace: sn\nsn: Updated\n-\n",
        ));

        self::assertSame(
            ['Updated'],
            $this->storage()->find(new Dn('cn=foo,dc=example,dc=com'))?->get('sn')?->getValues(),
        );
    }

    public function test_it_should_apply_a_delete_change_against_the_seeded_storage(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        $this->subject->applyChanges(new StringLdifLoader(
            "dn: cn=foo,dc=example,dc=com\nchangetype: delete\n",
        ));

        self::assertNull($this->storage()->find(new Dn('cn=foo,dc=example,dc=com')));
    }

    /**
     * RFC 2849 lets a change record carry controls, and the wire path routes this one to a subtree delete.
     */
    public function test_it_should_apply_a_delete_carrying_the_subtree_control_to_the_whole_subtree(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF . "\n\n" . self::SUBTREE_LDIF));

        $this->subject->applyChanges(new StringLdifLoader(
            "dn: ou=people,dc=example,dc=com\ncontrol: 1.2.840.113556.1.4.805 true\nchangetype: delete\n",
        ));

        self::assertNull($this->storage()->find(new Dn('cn=child,ou=people,dc=example,dc=com')));
        self::assertNull($this->storage()->find(new Dn('ou=people,dc=example,dc=com')));
    }

    public function test_it_should_refuse_a_change_record_carrying_a_critical_control_it_cannot_honor(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNAVAILABLE_CRITICAL_EXTENSION);

        $this->subject->applyChanges(new StringLdifLoader(
            "dn: cn=foo,dc=example,dc=com\ncontrol: 1.3.6.1.1.13.1 true\nchangetype: delete\n",
        ));
    }

    public function test_it_should_apply_a_change_record_carrying_a_non_critical_control_it_cannot_honor(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        $this->subject->applyChanges(new StringLdifLoader(
            "dn: cn=foo,dc=example,dc=com\ncontrol: 1.3.6.1.1.13.1 false\nchangetype: delete\n",
        ));

        self::assertNull($this->storage()->find(new Dn('cn=foo,dc=example,dc=com')));
    }

    public function test_it_should_refuse_a_subtree_delete_record_whose_assertion_does_not_match(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF . "\n\n" . self::SUBTREE_LDIF));

        try {
            $this->subject->applyChanges(new StringLdifLoader(
                "dn: ou=people,dc=example,dc=com\n"
                . "control: 1.2.840.113556.1.4.805 true\n"
                . "control: 1.3.6.1.1.12 true:: owoEAnNuBAROb3Bl\n"
                . "changetype: delete\n",
            ));
            self::fail('The assertion should have refused the subtree delete.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ASSERTION_FAILED,
                $e->getCode(),
            );
        }

        self::assertNotNull($this->storage()->find(new Dn('cn=child,ou=people,dc=example,dc=com')));
    }

    public function test_it_should_refuse_a_change_record_whose_assertion_does_not_match(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        try {
            $this->subject->applyChanges(new StringLdifLoader(
                "dn: cn=foo,dc=example,dc=com\n"
                . "control: 1.3.6.1.1.12 true:: owoEAnNuBAROb3Bl\n"
                . "changetype: delete\n",
            ));
            self::fail('The assertion should have refused the change record.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ASSERTION_FAILED,
                $e->getCode(),
            );
        }

        self::assertNotNull($this->storage()->find(new Dn('cn=foo,dc=example,dc=com')));
    }

    /**
     * @param Closure(LdapServer): mixed $write
     */
    #[DataProvider('replicaWriteProvider')]
    public function test_a_read_only_replica_refuses_an_offline_write_before_preparing_its_directory(
        Closure $write,
    ): void {
        $options = (new ServerOptions(
            TestServerOptions::database(PdoConfig::forSqlite(':memory:')),
            networkConfig: NetworkConfig::withPort(33389),
        ))->setReplicationConfig(ReplicationConfig::forReplica(new ConsumerConfig(new ClientOptions())));
        $directory = $this->createMock(DirectoryPreparationInterface::class);
        $directory
            ->expects(self::never())
            ->method('prepareToWrite');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('A read-only replica cannot be written locally; write to the provider instead.');

        $write(new LdapServer(
            $options,
            Container::forServer(
                $options,
                [DirectoryPreparationInterface::class => $directory],
            ),
        ));
    }

    /**
     * @return iterable<string, array{Closure(LdapServer): mixed}>
     */
    public static function replicaWriteProvider(): iterable
    {
        yield 'seed' => [
            static fn(LdapServer $server): LdapServer => $server->seed(new StringLdifLoader(self::SEED_LDIF)),
        ];
        yield 'seed entries' => [
            static fn(LdapServer $server): LdapServer => $server->seedEntries([]),
        ];
        yield 'an empty changelog' => [
            static fn(LdapServer $server): LdapServer => $server->applyChanges(new StringLdifLoader('')),
        ];
    }

    /**
     * @param Closure(LdapServer): mixed $offline
     */
    #[DataProvider('preparationProvider')]
    public function test_an_offline_entry_point_prepares_the_directory_for_what_it_does(
        Closure $offline,
        string $prepares,
        string $skips,
    ): void {
        $options = new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite(':memory:')));
        $directory = $this->createMock(DirectoryPreparationInterface::class);
        $directory
            ->expects(self::once())
            ->method($prepares);
        foreach ([$skips, 'prepareToServe', 'assertRequirementsMet'] as $never) {
            $directory
                ->expects(self::never())
                ->method($never);
        }

        $offline(new LdapServer(
            $options,
            Container::forServer(
                $options,
                [DirectoryPreparationInterface::class => $directory],
            ),
        ));
    }

    /**
     * @return iterable<string, array{Closure(LdapServer): mixed, string, string}>
     */
    public static function preparationProvider(): iterable
    {
        yield 'seed' => [
            static fn(LdapServer $server): LdapServer => $server->seed(new StringLdifLoader('')),
            'prepareToWrite',
            'prepareToRead',
        ];
        yield 'seed entries' => [
            static fn(LdapServer $server): LdapServer => $server->seedEntries([]),
            'prepareToWrite',
            'prepareToRead',
        ];
        yield 'apply changes' => [
            static fn(LdapServer $server): LdapServer => $server->applyChanges(new StringLdifLoader('')),
            'prepareToWrite',
            'prepareToRead',
        ];
        yield 'dump' => [
            static fn(LdapServer $server): LdapServer => $server->dump(new StringLdifOutput()),
            'prepareToRead',
            'prepareToWrite',
        ];
        yield 'reindex' => [
            static fn(LdapServer $server): LdapServer => $server->reindex(),
            'prepareToRead',
            'prepareToWrite',
        ];
    }

    public function test_it_should_dump_seeded_entries_to_the_given_output(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        $output = new StringLdifOutput();
        $this->subject->dump(
            $output,
            (new DumpOptions())->setBaseDn(new Dn('dc=example,dc=com')),
        );

        $ldif = $output->getLdif();
        self::assertStringStartsWith(
            'version: 1',
            $ldif,
        );
        self::assertStringContainsString(
            'dn: dc=example,dc=com',
            $ldif,
        );
        self::assertStringContainsString(
            'dn: cn=foo,dc=example,dc=com',
            $ldif,
        );
    }

    public function test_dump_seed_round_trip_preserves_entryUUID_and_create_timestamp(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        $originalFoo = $this->storage()->find(new Dn('cn=foo,dc=example,dc=com'));
        self::assertNotNull($originalFoo);
        $originalUuid = $originalFoo->get('entryUUID')?->firstValue();
        $originalTimestamp = $originalFoo->get('createTimestamp')?->firstValue();
        self::assertNotNull($originalUuid);
        self::assertNotNull($originalTimestamp);

        $output = new StringLdifOutput();
        $this->subject->dump(
            $output,
            (new DumpOptions())->setBaseDn(new Dn('dc=example,dc=com')),
        );

        $restoreOptions = TestServerOptions::defaults();
        $restoreContainer = Container::forServer($restoreOptions);
        (new LdapServer(
            $restoreOptions,
            $restoreContainer,
        ))->seed(new StringLdifLoader($output->getLdif()));

        $restoredFoo = $restoreContainer->get(ReadEntryInterface::class)
            ->find(new Dn('cn=foo,dc=example,dc=com'));
        self::assertNotNull($restoredFoo);
        self::assertSame(
            $originalUuid,
            $restoredFoo->get('entryUUID')?->firstValue(),
        );
        self::assertSame(
            $originalTimestamp,
            $restoredFoo->get('createTimestamp')?->firstValue(),
        );
    }

    public function test_a_dump_seeds_back_an_entry_moved_under_a_newer_parent(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));
        $this->subject->applyChanges(new StringLdifLoader(self::MOVE_UNDER_NEWER_PARENT_LDIF));

        $output = new StringLdifOutput();
        $this->subject->dump(
            $output,
            (new DumpOptions())->setBaseDn(new Dn('dc=example,dc=com')),
        );
        $restoreOptions = TestServerOptions::defaults();
        $restoreContainer = Container::forServer($restoreOptions);
        (new LdapServer(
            $restoreOptions,
            $restoreContainer,
        ))->seed(new StringLdifLoader($output->getLdif()));

        self::assertNotNull(
            $restoreContainer
                ->get(ReadEntryInterface::class)
                ->find(new Dn('cn=foo,ou=later,dc=example,dc=com')),
        );
    }

    public function test_it_should_apply_the_dump_options_filter(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        $output = new StringLdifOutput();
        $this->subject->dump(
            $output,
            (new DumpOptions())
                ->setBaseDn(new Dn('dc=example,dc=com'))
                ->setFilter(Filters::equal('objectClass', 'person')),
        );

        self::assertStringContainsString(
            'cn=foo,dc=example,dc=com',
            $output->getLdif(),
        );
        self::assertStringNotContainsString(
            'dn: dc=example,dc=com',
            $output->getLdif(),
        );
    }

    /**
     * @param Closure(LdapServer): mixed $offline
     */
    #[DataProvider('offlineEntryPointProvider')]
    public function test_an_offline_entry_point_refuses_a_naming_context_the_server_reserves_before_writing(
        Closure $offline,
    ): void {
        $options = new ServerOptions(new DatabaseConfig(
            PdoConfig::forSqlite(':memory:'),
            [
                'dc=example,dc=com',
                'commonName=config',
            ],
        ));
        $container = Container::forServer($options);

        try {
            $offline(new LdapServer(
                $options,
                $container,
            ));
            self::fail('A reserved naming context should have been refused.');
        } catch (RuntimeException $e) {
            self::assertSame(
                'The naming context "commonName=config" overlaps the server\'s own "cn=config".',
                $e->getMessage(),
            );
        }

        self::assertSame(
            [],
            $container->get(ReadEntryInterface::class)->rootDnList(),
        );
    }

    /**
     * @return iterable<string, array{Closure(LdapServer): mixed}>
     */
    public static function offlineEntryPointProvider(): iterable
    {
        yield 'seed' => [
            static fn(LdapServer $server): LdapServer => $server->seed(new StringLdifLoader(self::SEED_LDIF)),
        ];
        yield 'seed entries' => [
            static fn(LdapServer $server): LdapServer => $server->seedEntries([Entry::fromArray(
                'dc=example,dc=com',
                [
                    'objectClass' => ['domain'],
                    'dc' => ['example'],
                ],
            )]),
        ];
        yield 'apply changes' => [
            static fn(LdapServer $server): LdapServer => $server->applyChanges(new StringLdifLoader(
                "dn: dc=example,dc=com\nchangetype: add\nobjectClass: domain\ndc: example\n",
            )),
        ];
        yield 'dump' => [
            static fn(LdapServer $server): LdapServer => $server->dump(new StringLdifOutput()),
        ];
        yield 'reindex' => [
            static fn(LdapServer $server): LdapServer => $server->reindex(),
        ];
    }

    /**
     * @param Closure(LdapServer): mixed $write
     */
    #[DataProvider('serverOwnedWriteProvider')]
    public function test_an_offline_write_within_the_servers_own_context_is_refused(Closure $write): void
    {
        try {
            $write($this->subject);
            self::fail('A write within the server-owned context should have been refused.');
        } catch (RecordRefusedException $e) {
            self::assertSame(
                ResultCode::UNWILLING_TO_PERFORM,
                $e->getCode(),
            );
        }

        self::assertNull($this->storage()->find(new Dn('cn=config')));
    }

    /**
     * @return iterable<string, array{Closure(LdapServer): mixed}>
     */
    public static function serverOwnedWriteProvider(): iterable
    {
        yield 'seed' => [
            static fn(LdapServer $server): LdapServer => $server->seed(new StringLdifLoader(
                "dn: cn=config\nobjectClass: applicationProcess\ncn: config\n",
            )),
        ];
        yield 'apply changes' => [
            static fn(LdapServer $server): LdapServer => $server->applyChanges(new StringLdifLoader(
                "dn: cn=config\nchangetype: add\nobjectClass: applicationProcess\ncn: config\n",
            )),
        ];
    }

    public function test_seeding_leaves_the_servers_own_context_to_the_server_to_build(): void
    {
        $this->subject->seed(new StringLdifLoader(self::SEED_LDIF));

        self::assertNull($this->storage()->find(new Dn('cn=config')));
    }

    /**
     * The container-built storage the server operates on.
     */
    private function storage(): ReadEntryInterface
    {
        return $this->container->get(ReadEntryInterface::class);
    }

    private function exampleDomain(): Entry
    {
        return Entry::fromArray(
            'dc=example,dc=com',
            [
                'objectClass' => ['top', 'domain'],
                'dc' => ['example'],
            ],
        );
    }

    private function requireRunnerExtensions(RunnerMode $runner): void
    {
        if ($runner === RunnerMode::Swoole) {
            $this->requireSwoole();

            return;
        }

        $this->requirePcntl();
        $this->requirePosix();
    }
}
