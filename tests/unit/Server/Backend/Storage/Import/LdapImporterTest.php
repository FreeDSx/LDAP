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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Import;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use Tests\Support\FreeDSx\Ldap\Backend\Storage\ConflictingTransaction;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class LdapImporterTest extends TestCase
{
    use ServerContainerTrait;

    private InMemoryStorage $storage;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
    }

    public function test_importEntries_persists_all_entries(): void
    {
        $this->importer()->importEntries([
            $this->domain(),
            $this->person('cn=Alice,dc=example,dc=com'),
        ]);

        self::assertNotNull($this->storage->find(new Dn('dc=example,dc=com')));
        self::assertNotNull($this->storage->find(new Dn('cn=alice,dc=example,dc=com')));
    }

    public function test_importEntries_handles_empty_input(): void
    {
        $this->importer()->importEntries([]);

        self::assertNull($this->storage->find(new Dn('dc=example,dc=com')));
    }

    public function test_importEntries_requires_input_in_depth_first_order(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->importer()->importEntries([
            $this->person('cn=Alice,dc=example,dc=com'),
            $this->domain(),
        ]);
    }

    public function test_importEntries_throws_when_parent_is_missing(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->importer()->importEntries([
            $this->person('cn=Alice,dc=example,dc=com'),
        ]);
    }

    public function test_importEntries_accepts_existing_parent_in_pre_seeded_storage(): void
    {
        $this->importer()->importEntries([$this->domain()]);
        $this->importer()->importEntries([$this->person('cn=Alice,dc=example,dc=com')]);

        self::assertNotNull($this->storage->find(new Dn('cn=alice,dc=example,dc=com')));
    }

    public function test_importEntries_ignoreValidation_still_requires_a_parent(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->importer()->importEntries(
            entries: [$this->person('cn=Alice,dc=example,dc=com')],
            ignoreValidation: true,
        );
    }

    public function test_importEntries_ignoreValidation_still_loads_a_naming_context_root(): void
    {
        $this->importer()->importEntries(
            entries: [$this->domain()],
            ignoreValidation: true,
        );

        self::assertNotNull($this->storage->find(new Dn('dc=example,dc=com')));
    }

    public function test_importEntries_stamps_operational_attributes_by_default(): void
    {
        $this->importer()->importEntries([$this->domain()]);

        self::assertMatchesRegularExpression(
            '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/',
            $this->storage->find(new Dn('dc=example,dc=com'))?->get('entryUUID')?->firstValue() ?? '',
        );
    }

    public function test_importEntries_keeps_the_operational_attributes_the_source_supplied(): void
    {
        $entry = $this->domain();
        $entry->add('entryUUID', '11111111-2222-4333-8444-555555555555');

        $this->importer()->importEntries([$entry]);

        self::assertSame(
            '11111111-2222-4333-8444-555555555555',
            $this->storage->find(new Dn('dc=example,dc=com'))?->get('entryUUID')?->firstValue(),
        );
    }

    public function test_importEntries_records_the_creator_dn_on_stamped_entries(): void
    {
        $this->importer()->importEntries(
            entries: [$this->domain()],
            creatorDn: new Dn('cn=Importer,dc=example,dc=com'),
        );

        self::assertSame(
            'cn=Importer,dc=example,dc=com',
            $this->storage->find(new Dn('dc=example,dc=com'))?->get('creatorsName')?->firstValue(),
        );
    }

    public function test_importEntries_throws_for_an_invalid_creator_dn(): void
    {
        self::expectException(InvalidArgumentException::class);
        self::expectExceptionMessage('The import creator DN "not a dn" is not a valid DN.');

        $this->importer()->importEntries(
            entries: [],
            creatorDn: new Dn('not a dn'),
        );
    }

    public function test_importEntries_refuses_an_entry_that_already_exists(): void
    {
        $this->importer()->importEntries([$this->domain()]);

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::ENTRY_ALREADY_EXISTS);

        $this->importer()->importEntries([$this->domain()]);
    }

    public function test_importEntries_records_the_counts_once_the_batch_commits(): void
    {
        $logger = new RecordingLogger();

        $this->importerFor(
            $this->storage,
            $this->optionsLogging($logger),
        )->importEntries([
            $this->domain(),
            $this->person('cn=Alice,dc=example,dc=com'),
        ]);

        self::assertSame(
            [ServerEvent::BulkImportCompleted->value],
            $this->loggedEvents($logger),
        );
        self::assertSame(
            2,
            $logger->records[0]['context'][EventContext::ENTRIES_ADDED] ?? null,
        );
    }

    public function test_importEntries_records_each_entry_it_skipped(): void
    {
        $this->importerFor(
            $this->storage,
            $this->optionsLogging(new RecordingLogger()),
        )->importEntries([$this->domain()]);
        $logger = new RecordingLogger();

        $this->importerFor(
            $this->storage,
            $this->optionsLogging($logger),
        )->importEntries(
            entries: [$this->domain()],
            skipExisting: true,
        );

        self::assertSame(
            [
                ServerEvent::EntrySkipped->value,
                ServerEvent::BulkImportCompleted->value,
            ],
            $this->loggedEvents($logger),
        );
        self::assertSame(
            1,
            $logger->records[1]['context'][EventContext::ENTRIES_SKIPPED] ?? null,
        );
    }

    public function test_importEntries_records_a_failure_rather_than_a_completion(): void
    {
        $logger = new RecordingLogger();
        $options = $this->optionsLogging($logger);

        $this->importerFor($this->storage, $options)->importEntries([$this->domain()]);
        $logger->records = [];

        try {
            $this->importerFor($this->storage, $options)->importEntries([$this->domain()]);
        } catch (OperationException) {
        }

        self::assertSame(
            [ServerEvent::BulkImportFailed->value],
            $this->loggedEvents($logger),
        );
    }

    public function test_importEntries_records_a_failure_the_storage_layer_raised(): void
    {
        $logger = new RecordingLogger();
        $transaction = $this->createMock(TransactionalWriteInterface::class);
        $transaction->method('atomic')
            ->willThrowException(new StorageIoException('Unable to stage the import.'));

        try {
            $this->importerFor(
                $this->storage,
                $this->optionsLogging($logger),
                [TransactionalWriteInterface::class => $transaction],
            )->importEntries([$this->domain()]);
            self::fail('Expected StorageIoException was not thrown.');
        } catch (StorageIoException) {
        }

        self::assertSame(
            [ServerEvent::BulkImportFailed->value],
            $this->loggedEvents($logger),
        );
    }

    public function test_importEntries_starts_over_when_its_first_entry_conflicts_with_another_write(): void
    {
        $this->importerConflictingAt(1)->importEntries($this->streamOfTwo());

        self::assertNotNull($this->storage->find(new Dn('cn=alice,dc=example,dc=com')));
    }

    public function test_importEntries_is_busy_when_a_later_entry_conflicts_with_another_write(): void
    {
        self::expectException(StorageBusyException::class);

        $this->importerConflictingAt(2)->importEntries($this->streamOfTwo());
    }

    public function test_importEntries_is_busy_when_the_entry_after_a_skipped_one_conflicts_with_another_write(): void
    {
        $this->importer()->importEntries([$this->domain()]);

        self::expectException(StorageBusyException::class);

        $this->importerConflictingAt(1)->importEntries(
            entries: $this->streamOfTwo(),
            skipExisting: true,
        );
    }

    public function test_importEntries_does_not_mutate_the_entries_it_was_given(): void
    {
        $entry = $this->domain();

        $this->importer()->importEntries([$entry]);

        self::assertNull($entry->get('entryUUID'));
    }

    public function test_importEntries_rejects_a_schema_violation_in_strict_mode(): void
    {
        self::expectException(OperationException::class);

        $this->importerFor(
            $this->storage,
            TestServerOptions::validatedCore(SchemaValidationMode::Strict),
        )->importEntries([$this->schemaViolation()]);
    }

    public function test_importEntries_allows_a_schema_violation_in_lenient_mode(): void
    {
        $this->importerFor(
            $this->storage,
            TestServerOptions::validatedCore(SchemaValidationMode::Lenient),
        )->importEntries([$this->schemaViolation()]);

        self::assertNotNull($this->storage->find(new Dn('dc=example,dc=com')));
    }

    public function test_importEntries_ignoreValidation_relaxes_schema_validation_in_strict_mode(): void
    {
        $this->importerFor(
            $this->storage,
            TestServerOptions::validatedCore(SchemaValidationMode::Strict),
        )->importEntries(
            entries: [$this->schemaViolation()],
            ignoreValidation: true,
        );

        self::assertNotNull($this->storage->find(new Dn('dc=example,dc=com')));
    }

    public function test_importEntries_ignoreValidation_still_rejects_an_invalid_attribute_syntax(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_ATTRIBUTE_SYNTAX);

        $this->importerFor(
            $this->storage,
            TestServerOptions::validatedCore(SchemaValidationMode::Strict),
        )->importEntries(
            entries: [
                new Entry(
                    new Dn('dc=example,dc=com'),
                    new Attribute('dc', 'example'),
                    new Attribute('objectClass', 'top', 'domain'),
                    new Attribute('seeAlso', 'not a dn'),
                ),
            ],
            ignoreValidation: true,
        );
    }

    /**
     * @return array<string, array{Attribute}>
     */
    public static function derivedAttributeProvider(): array
    {
        return [
            'whether the entry has children' => [
                new Attribute(
                    'hasSubordinates',
                    'TRUE',
                ),
            ],
            'the password policy in effect' => [
                new Attribute(
                    'pwdPolicySubentry',
                    'cn=policy,dc=example,dc=com',
                ),
            ],
        ];
    }

    #[DataProvider('derivedAttributeProvider')]
    public function test_importEntries_ignoreValidation_still_refuses_a_derived_attribute(Attribute $derived): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->importerFor(
            $this->storage,
            TestServerOptions::validatedCore(SchemaValidationMode::Strict),
        )->importEntries(
            entries: [
                new Entry(
                    new Dn('dc=example,dc=com'),
                    new Attribute('dc', 'example'),
                    new Attribute('objectClass', 'top', 'domain'),
                    $derived,
                ),
            ],
            ignoreValidation: true,
        );
    }

    public function test_importEntries_keeps_a_pre_hashed_password_within_the_hash_limits(): void
    {
        $this->importer()->importEntries([
            $this->domain(),
            $this->personWithPassword('{SSHA}c2FsdGVkaGFzaA=='),
        ]);

        self::assertSame(
            ['{SSHA}c2FsdGVkaGFzaA=='],
            $this->storage->find(new Dn('cn=alice,dc=example,dc=com'))?->get('userPassword')?->getValues(),
        );
    }

    public function test_importEntries_refuses_a_pre_hashed_password_over_the_hash_limits(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->importer()->importEntries([
            $this->domain(),
            $this->personWithPassword('{CRYPT}$6$rounds=2000000$saltsaltsalt$hash'),
        ]);
    }

    public function test_importEntries_ignoreValidation_still_refuses_an_entry_named_by_an_operational_attribute(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NAMING_VIOLATION);

        $this->importerFor(
            $this->storage,
            TestServerOptions::validatedCore(SchemaValidationMode::Strict),
        )->importEntries(
            entries: [
                $this->domain(),
                new Entry(
                    new Dn('entryUUID=a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d,dc=example,dc=com'),
                    new Attribute('objectClass', 'device'),
                    new Attribute('cn', 'Named'),
                ),
            ],
            ignoreValidation: true,
        );
    }

    public function test_importEntries_ignoreValidation_still_refuses_an_rdn_repeating_a_type(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INVALID_DN_SYNTAX);

        $this->importerFor(
            $this->storage,
            TestServerOptions::validatedCore(SchemaValidationMode::Strict),
        )->importEntries(
            entries: [
                $this->domain(),
                new Entry(
                    new Dn('cn=a+cn=a,dc=example,dc=com'),
                    new Attribute(
                        'objectClass',
                        'device',
                    ),
                    new Attribute(
                        'cn',
                        'a',
                    ),
                ),
            ],
            ignoreValidation: true,
        );
    }

    public function test_importEntries_ignoreValidation_still_refuses_an_entry_named_by_a_linked_attribute(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::NAMING_VIOLATION);

        $this->importerFor(
            $this->storage,
            TestServerOptions::validatedCore(SchemaValidationMode::Strict),
        )->importEntries(
            entries: [
                $this->domain(),
                new Entry(
                    new Dn('seeAlso=dc=example\,dc=com,dc=example,dc=com'),
                    new Attribute(
                        'objectClass',
                        'device',
                        'extensibleObject',
                    ),
                    new Attribute(
                        'cn',
                        'Named',
                    ),
                    new Attribute(
                        'seeAlso',
                        'dc=example,dc=com',
                    ),
                ),
            ],
            ignoreValidation: true,
        );
    }

    public function test_importEntries_ignoreValidation_still_refuses_an_entry_holding_two_entry_uuids(): void
    {
        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->importerFor(
            $this->storage,
            TestServerOptions::validatedCore(SchemaValidationMode::Strict),
        )->importEntries(
            entries: [
                new Entry(
                    new Dn('dc=example,dc=com'),
                    new Attribute('dc', 'example'),
                    new Attribute('objectClass', 'top', 'domain'),
                    new Attribute(
                        'entryUUID',
                        'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
                        '597ae2f6-16a6-1027-98f4-d28b5365dc14',
                    ),
                ),
            ],
            ignoreValidation: true,
        );
    }

    public function test_importEntries_stores_an_entry_spelled_with_aliases_under_the_primary_names(): void
    {
        $this->importer()->importEntries([
            $this->domain(),
            new Entry(
                new Dn('commonName=Alice,dc=example,dc=com'),
                new Attribute('commonName', 'Alice'),
                new Attribute('surname', 'Anderson'),
                new Attribute('objectClass', 'top', 'person'),
            ),
        ]);

        $alice = $this->storage->find(new Dn('cn=alice,dc=example,dc=com'));

        self::assertNotNull($alice);
        self::assertSame(
            'cn=Alice,dc=example,dc=com',
            $alice->getDn()->toString(),
        );
        self::assertSame(
            ['Anderson'],
            $alice->get('sn')?->getValues(),
        );
    }

    private function optionsLogging(RecordingLogger $logger): ServerOptions
    {
        return TestServerOptions::unvalidatedCore()->setLogger($logger);
    }

    /**
     * @return list<string>
     */
    private function loggedEvents(RecordingLogger $logger): array
    {
        $events = [];
        foreach ($logger->records as $record) {
            $event = $record['context']['event'] ?? null;
            if (is_string($event)) {
                $events[] = $event;
            }
        }

        return $events;
    }

    private function importer(): LdapImporter
    {
        return $this->importerFor($this->storage);
    }

    /**
     * @param array<class-string, object> $sharedInstances
     */
    private function importerFor(
        InMemoryStorage $storage,
        ?ServerOptions $options = null,
        array $sharedInstances = [],
    ): LdapImporter {
        return $this->containerFor(
            $storage,
            $options ?? TestServerOptions::unvalidatedCore(),
            $sharedInstances,
        )->get(LdapImporter::class);
    }

    private function importerConflictingAt(int $entry): LdapImporter
    {
        return $this->importerFor(
            $this->storage,
            sharedInstances: [
                TransactionalWriteInterface::class => new ConflictingTransaction(
                    $this->storage,
                    conflictsAt: $entry,
                ),
            ],
        );
    }

    /**
     * @return Generator<Entry>
     */
    private function streamOfTwo(): Generator
    {
        yield $this->domain();
        yield $this->person('cn=Alice,dc=example,dc=com');
    }

    private function domain(): Entry
    {
        return new Entry(
            new Dn('dc=example,dc=com'),
            new Attribute('dc', 'example'),
            new Attribute('objectClass', 'top', 'domain'),
        );
    }

    private function person(string $dn): Entry
    {
        return new Entry(
            new Dn($dn),
            new Attribute('cn', 'Alice'),
            new Attribute('sn', 'Anderson'),
            new Attribute('objectClass', 'top', 'person'),
        );
    }

    private function personWithPassword(string $password): Entry
    {
        $person = $this->person('cn=Alice,dc=example,dc=com');
        $person->add(new Attribute(
            'userPassword',
            $password,
        ));

        return $person;
    }

    private function schemaViolation(): Entry
    {
        return new Entry(
            new Dn('dc=example,dc=com'),
            new Attribute('cn', 'foo'),
            new Attribute('objectClass', 'top', 'person'),
        );
    }
}
