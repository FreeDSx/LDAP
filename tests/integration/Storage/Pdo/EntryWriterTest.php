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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\MissingEntryUuidException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\PdoDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\StorageConnections;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\PendingLinkWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\TrigramSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\SubtreeEnumerator;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\CrossContextMoveException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnTooLongException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\PartialValuesException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\EntryLinkFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\RecordingPdo;
use Tests\Support\FreeDSx\Ldap\Pdo\SqliteSidecarTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\BacklinkHolderStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\ChildDNsStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\EntriesAtStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryIdentityStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;
use Tests\Support\FreeDSx\Ldap\Storage\LinkedUidStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\SignalledListStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\SubtreeRenameStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\SubtreeWalkStorageContractTests;

final class EntryWriterTest extends TestCase
{
    use BacklinkHolderStorageContractTests;
    use ChildDNsStorageContractTests;
    use EntriesAtStorageContractTests;
    use EntryIdentityStorageContractTests;
    use EntryLinkFixtureTrait;
    use LinkedUidStorageContractTests;
    use SignalledListStorageContractTests;
    use SqliteSidecarTrait;
    use SubtreeRenameStorageContractTests;
    use SubtreeWalkStorageContractTests;

    private const BASE = 'dc=example,dc=com';

    private const ALICE = 'cn=Alice,dc=example,dc=com';

    private RecordingPdo $pdo;

    private EntryWriter $subject;

    private EntryReader $reader;

    private EntryLister $lister;

    private PendingLinkWriter $links;

    protected function setUp(): void
    {
        $this->pdo = new RecordingPdo('sqlite::memory:');
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply($this->pdo);

        $container = KeyedNamingContexts::in(Container::forServer(
            TestServerOptions::sqlite(),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo)],
        ));
        $this->subject = $container->get(EntryWriter::class);
        $this->reader = $container->get(EntryReader::class);
        $this->lister = $container->get(EntryLister::class);
        $this->links = $container->get(PendingLinkWriter::class);
    }

    public function test_storing_a_range_of_an_attributes_values_is_refused(): void
    {
        $this->expectException(PartialValuesException::class);

        $this->subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=Admins,dc=example,dc=com'),
            new Attribute('member;range=0-2', 'cn=Bob,dc=example,dc=com'),
        )));
    }

    public function test_store_persists_the_entry(): void
    {
        $this->subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=Persistent,dc=example,dc=com'),
            new Attribute('cn', 'Persistent'),
        )));

        self::assertNotNull($this->reader->find(new Dn('cn=persistent,dc=example,dc=com')));
    }

    public function test_insert_persists_the_entry(): void
    {
        $this->subject->insert(EntryFixture::withUuid(new Entry(
            new Dn('cn=Fresh,dc=example,dc=com'),
            new Attribute('cn', 'Fresh'),
        )));

        self::assertNotNull($this->reader->find(new Dn('cn=fresh,dc=example,dc=com')));
    }

    public function test_insert_writes_sidecar_and_trigram_rows_without_deleting_first(): void
    {
        [$subject, $pdo] = $this->recordingTrigramWriter();

        $subject->insert(EntryFixture::withUuid(new Entry(
            new Dn('cn=Fresh,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Fresh',
            ),
        )));

        self::assertSame(
            [],
            $pdo->runsMatching('DELETE FROM entry_attribute_values'),
        );
        self::assertSame(
            [],
            $pdo->runsMatching('DELETE FROM entry_attribute_trigrams'),
        );
        self::assertCount(
            1,
            $pdo->runsMatching('INSERT INTO entry_attribute_values'),
        );
        self::assertCount(
            1,
            $pdo->runsMatching('INSERT INTO entry_attribute_trigrams'),
        );
        self::assertGreaterThan(
            0,
            $this->intQuery(
                $pdo,
                'SELECT COUNT(*) FROM entry_attribute_trigrams',
            ),
        );
    }

    public function test_store_of_a_new_entry_writes_sidecar_and_trigram_rows_without_deleting_first(): void
    {
        [$subject, $pdo] = $this->recordingTrigramWriter();

        $subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=Fresh,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Fresh',
            ),
        )));

        self::assertSame(
            [],
            $pdo->runsMatching('DELETE FROM entry_attribute_values'),
        );
        self::assertSame(
            [],
            $pdo->runsMatching('DELETE FROM entry_attribute_trigrams'),
        );
        self::assertCount(
            1,
            $pdo->runsMatching('INSERT INTO entry_attribute_values'),
        );
        self::assertCount(
            1,
            $pdo->runsMatching('INSERT INTO entry_attribute_trigrams'),
        );
    }

    public function test_store_rebuilding_an_existing_entry_deletes_and_rewrites_sidecar_and_trigram_rows(): void
    {
        [$subject, $pdo] = $this->recordingTrigramWriter();
        $entry = EntryFixture::withUuid(new Entry(
            new Dn('cn=Fresh,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Fresh',
            ),
        ));
        $subject->insert($entry);

        $rebuilt = $entry->makeCopy();
        $rebuilt->set(
            'cn',
            'Rebuilt',
        );
        $subject->store(
            $rebuilt,
            rebuildIndexes: true,
        );

        self::assertCount(
            1,
            $pdo->runsMatching('DELETE FROM entry_attribute_values'),
        );
        self::assertCount(
            1,
            $pdo->runsMatching('DELETE FROM entry_attribute_trigrams'),
        );
        self::assertSame(
            0,
            $this->intQuery(
                $pdo,
                "SELECT COUNT(*) FROM entry_attribute_trigrams WHERE trigram = 'fre'",
            ),
        );
        self::assertSame(
            1,
            $this->intQuery(
                $pdo,
                "SELECT COUNT(*) FROM entry_attribute_trigrams WHERE trigram = 'reb'",
            ),
        );
    }

    public function test_updating_an_entry_binds_deleted_numeric_sidecar_values_as_strings(): void
    {
        $entry = EntryFixture::withUuid(new Entry(
            new Dn('cn=Numeric,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Numeric',
            ),
            new Attribute(
                'description',
                '0',
                'alice',
                '1000',
                '01000',
            ),
        ));
        $this->subject->insert($entry);

        $updated = $entry->makeCopy();
        $updated->set(
            'description',
            'alice',
            '01000',
        );
        $this->subject->store($updated);

        $deletes = $this->pdo->bindingsMatching('DELETE FROM entry_attribute_values');

        self::assertCount(
            1,
            $deletes,
        );
        self::assertSame(
            [
                ['0', PDO::PARAM_STR],
                ['1000', PDO::PARAM_STR],
            ],
            [
                $deletes[0][3],
                $deletes[0][5],
            ],
        );
    }

    public function test_store_refuses_an_entry_without_an_entry_uuid(): void
    {
        $this->expectException(MissingEntryUuidException::class);

        $this->subject->store(new Entry(
            new Dn(self::ALICE),
            new Attribute('cn', 'Alice'),
        ));
    }

    public function test_insert_refuses_an_entry_without_an_entry_uuid(): void
    {
        $this->expectException(MissingEntryUuidException::class);

        $this->subject->insert(new Entry(
            new Dn(self::ALICE),
            new Attribute('cn', 'Alice'),
        ));
    }

    public function test_insert_keeps_the_entry_uuid_lowercased_in_its_own_column(): void
    {
        $this->subject->insert(new Entry(
            new Dn(self::ALICE),
            new Attribute('cn', 'Alice'),
            new Attribute('entryUUID', 'A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D'),
        ));

        self::assertSame(
            'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
            $this->entryUuidColumnOf(self::ALICE),
        );
    }

    public function test_store_keeps_the_entry_uuid_lowercased_in_its_own_column(): void
    {
        $this->subject->store(new Entry(
            new Dn(self::ALICE),
            new Attribute('cn', 'Alice'),
            new Attribute('entryUUID', 'A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D'),
        ));

        self::assertSame(
            'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
            $this->entryUuidColumnOf(self::ALICE),
        );
    }

    public function test_storing_the_same_entry_uuid_keeps_the_storage_key(): void
    {
        $this->storeNamed('Alice');
        $before = $this->entryIdOf(self::ALICE);

        $this->storeDescribed('Alice', 'updated');

        self::assertSame(
            $before,
            $this->entryIdOf(self::ALICE),
        );
    }

    public function test_storing_a_different_entry_uuid_gives_the_replacement_a_new_storage_key(): void
    {
        $this->storeNamed('Alice');
        $before = $this->entryIdOf(self::ALICE);
        // SQLite reissues the highest key once its row is gone, so a later row holds it above the one replaced.
        $this->storeNamed('Bob');

        $this->subject->store(new Entry(
            new Dn(self::ALICE),
            new Attribute('cn', 'Alice'),
            new Attribute('entryUUID', 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d'),
        ));

        self::assertNotSame(
            $before,
            $this->entryIdOf(self::ALICE),
        );
    }

    public function test_storing_the_same_entry_uuid_keeps_the_links_naming_it(): void
    {
        $this->linkAdminsToBob();

        $this->storeNamed('Bob');

        self::assertSame(
            ['cn=Bob,dc=example,dc=com'],
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))
                ?->get('member')
                ?->getValues(),
        );
    }

    public function test_a_replaced_entry_drops_out_of_the_linked_attributes_naming_it(): void
    {
        $this->linkAdminsToBob();

        $this->subject->store(new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn', 'Bob'),
            new Attribute('entryUUID', 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d'),
        ));

        self::assertNull(
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))?->get('member'),
        );
    }

    public function test_insert_refuses_a_dn_that_is_taken(): void
    {
        $this->storeNamed('Alice');

        $this->expectException(EntryAlreadyExistsException::class);

        $this->subject->insert(EntryFixture::withUuid(new Entry(
            new Dn(self::ALICE),
            new Attribute('cn', 'Alice'),
        )));
    }

    public function test_insert_leaves_the_entry_it_refused_untouched(): void
    {
        $this->storeNamed('Alice');

        try {
            $this->subject->insert(EntryFixture::withUuid(new Entry(
                new Dn(self::ALICE),
                new Attribute('cn', 'Alice'),
                new Attribute('description', 'overwritten'),
            )));
        } catch (EntryAlreadyExistsException) {
            // Expected, since the DN is taken.
        }

        self::assertNull($this->reader->find(new Dn(self::ALICE))?->get('description'));
    }

    public function test_renaming_a_subtree_onto_an_occupied_dn_is_refused(): void
    {
        $this->storeNamed('Alice');
        $this->storeNamed('Taken');

        $this->expectException(EntryAlreadyExistsException::class);

        $this->subject->renameSubtree(
            new Dn(self::ALICE),
            new Dn('cn=Taken,dc=example,dc=com'),
        );
    }

    public function test_a_rename_leaves_an_entry_whose_parent_is_not_stored_where_it_was(): void
    {
        $this->storeAll(
            $this->subject,
            'ou=Staff,dc=example,dc=com',
            'cn=Orphan,ou=Missing,ou=Staff,dc=example,dc=com',
        );

        $this->subject->renameSubtree(
            new Dn('ou=Staff,dc=example,dc=com'),
            new Dn('ou=Crew,dc=example,dc=com'),
        );

        self::assertNotNull($this->reader->find(new Dn('cn=orphan,ou=missing,ou=staff,dc=example,dc=com')));
        self::assertNull($this->reader->find(new Dn('cn=orphan,ou=missing,ou=crew,dc=example,dc=com')));
    }

    public function test_a_replica_rename_carries_an_entry_whose_parent_is_not_stored(): void
    {
        $writer = $this->replicaWriter();
        $this->storeAll(
            $writer,
            'ou=Staff,dc=example,dc=com',
            'cn=Orphan,ou=Missing,ou=Staff,dc=example,dc=com',
        );

        $writer->renameSubtree(
            new Dn('ou=Staff,dc=example,dc=com'),
            new Dn('ou=Crew,dc=example,dc=com'),
        );

        self::assertNull($this->reader->find(new Dn('cn=orphan,ou=missing,ou=staff,dc=example,dc=com')));
        self::assertSame(
            'cn=Orphan,ou=Missing,ou=Crew,dc=example,dc=com',
            $this->reader->find(new Dn('cn=orphan,ou=missing,ou=crew,dc=example,dc=com'))?->getDn()->toString(),
        );
        self::assertSame(
            ['cn=orphan,ou=missing,ou=crew,dc=example,dc=com'],
            $this->lister->childDNs(['ou=missing,ou=crew,dc=example,dc=com']),
        );
    }

    public function test_a_replica_rename_reads_a_like_wildcard_in_the_base_literally(): void
    {
        $writer = $this->replicaWriter();
        $this->storeAll(
            $writer,
            'ou=Sta_ff,dc=example,dc=com',
            'cn=Outsider,ou=Missing,ou=StaXff,dc=example,dc=com',
        );

        $writer->renameSubtree(
            new Dn('ou=Sta_ff,dc=example,dc=com'),
            new Dn('ou=Crew,dc=example,dc=com'),
        );

        self::assertNotNull($this->reader->find(new Dn('cn=outsider,ou=missing,ou=staxff,dc=example,dc=com')));
    }

    public function test_a_replica_rename_into_another_naming_context_is_refused(): void
    {
        $writer = $this->replicaWriter();
        $this->storeAll(
            $writer,
            'ou=Staff,dc=example,dc=com',
            'o=acme',
        );

        $this->expectException(CrossContextMoveException::class);

        $writer->renameSubtree(
            new Dn('ou=Staff,dc=example,dc=com'),
            new Dn('ou=Staff,o=acme'),
        );
    }

    public function test_remove_deletes_the_entry(): void
    {
        $this->storeNamed('Alice');

        $this->subject->remove(new Dn(self::ALICE));

        self::assertNull($this->reader->find(new Dn(self::ALICE)));
    }

    public function test_remove_all_deletes_every_given_entry_and_counts_only_those_it_found(): void
    {
        foreach (range(1, 3) as $i) {
            $this->storeNamed("e{$i}");
        }

        self::assertSame(
            2,
            $this->subject->removeAll([
                (new Dn('cn=e1,dc=example,dc=com'))->normalize(),
                (new Dn('cn=gone,dc=example,dc=com'))->normalize(),
                (new Dn('cn=e3,dc=example,dc=com'))->normalize(),
            ]),
        );
        self::assertFalse($this->reader->exists(new Dn('cn=e1,dc=example,dc=com')));
        self::assertTrue($this->reader->exists(new Dn('cn=e2,dc=example,dc=com')));
        self::assertFalse($this->reader->exists(new Dn('cn=e3,dc=example,dc=com')));
    }

    public function test_remove_all_spans_more_entries_than_one_batch(): void
    {
        $entryDNs = [];
        foreach (range(1, 1200) as $i) {
            $entryDNs[] = $this->storeNamed("b{$i}");
        }

        self::assertSame(
            1200,
            $this->subject->removeAll($entryDNs),
        );
        self::assertFalse($this->reader->exists(new Dn('cn=b1,dc=example,dc=com')));
        self::assertFalse($this->reader->exists(new Dn('cn=b600,dc=example,dc=com')));
        self::assertFalse($this->reader->exists(new Dn('cn=b1200,dc=example,dc=com')));
    }

    public function test_a_dn_longer_than_the_dialect_allows_is_refused(): void
    {
        $dialect = $this->createStub(PdoDialectInterface::class);
        $dialect->method('maxDnLength')
            ->willReturn(10);
        $provider = new SharedPdoConnectionProvider($this->pdo);
        $subject = Container::forServer(
            TestServerOptions::sqlite(),
            [
                StorageConnections::class => new StorageConnections(
                    $provider,
                    $provider,
                ),
                PdoDialectInterface::class => $dialect,
            ],
        )->get(EntryWriter::class);

        $this->expectException(DnTooLongException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);
        $this->expectExceptionMessage('exceeds the storage backend limit');

        $subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=VeryLongNameThatExceedsTheLimit,dc=example,dc=com'),
            new Attribute('cn', 'VeryLongNameThatExceedsTheLimit'),
        )));
    }

    public function test_a_long_dn_is_stored_when_the_dialect_has_no_length_limit(): void
    {
        $longDn = 'cn=' . str_repeat('a', 500) . ',dc=example,dc=com';

        $this->subject->store(EntryFixture::withUuid(new Entry(
            new Dn($longDn),
            new Attribute('cn', str_repeat('a', 500)),
        )));

        self::assertNotNull($this->reader->find(new Dn($longDn)));
    }

    public function test_an_attribute_wider_than_one_statement_writes_every_index_row(): void
    {
        $this->subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=wide,dc=example,dc=com'),
            new Attribute('cn', 'wide'),
            new Attribute('description', ...$this->values('wide value', 1000)),
        )));

        self::assertSame(
            199,
            $this->widestSidecarInsert(),
        );
        self::assertSame(
            ['cn=wide,dc=example,dc=com'],
            $this->matchingDNs(Filters::equal('description', 'wide value 999')),
        );
    }

    public function test_adding_one_value_writes_one_index_row_rather_than_the_whole_attribute(): void
    {
        $values = $this->values('growing value', 300);
        $this->storeDescribed('growing', ...$values);
        $this->pdo->prepared = [];

        $this->storeDescribed('growing', ...[...$values, 'growing value 301']);

        self::assertSame(
            1,
            $this->widestSidecarInsert(),
        );
        self::assertSame(
            [],
            $this->pdo->preparedMatching('DELETE FROM entry_attribute_values'),
        );
    }

    public function test_removing_one_value_deletes_one_index_row_and_inserts_nothing(): void
    {
        $values = $this->values('shrinking value', 300);
        $this->storeDescribed('shrinking', ...$values);
        $this->pdo->prepared = [];

        array_pop($values);
        $this->storeDescribed('shrinking', ...$values);

        self::assertCount(
            1,
            $this->pdo->preparedMatching('(attr_name_lower, value_lower) IN'),
        );
        self::assertSame(
            [],
            $this->pdo->preparedMatching('INSERT INTO entry_attribute_values'),
        );
    }

    public function test_a_modify_of_another_attribute_leaves_a_wide_attributes_index_untouched(): void
    {
        $dn = new Dn('cn=stable,dc=example,dc=com');
        $values = $this->values('stable value', 300);
        $this->subject->store(EntryFixture::withUuid(new Entry(
            $dn,
            new Attribute('cn', 'stable'),
            new Attribute('title', 'before'),
            new Attribute('description', ...$values),
        )));
        $this->pdo->prepared = [];

        $this->subject->store(EntryFixture::withUuid(new Entry(
            $dn,
            new Attribute('cn', 'stable'),
            new Attribute('title', 'after'),
            new Attribute('description', ...$values),
        )));

        self::assertSame(
            1,
            $this->widestSidecarInsert(),
        );
        self::assertSame(
            ['cn=stable,dc=example,dc=com'],
            $this->matchingDNs(Filters::equal('description', 'stable value 300')),
        );
    }

    public function test_a_swapped_value_leaves_the_index_matching_the_survivors_and_the_new_value(): void
    {
        $this->storeDescribed('swapped', 'kept value', 'old value');

        $this->storeDescribed('swapped', 'kept value', 'new value');

        self::assertSame(
            ['cn=swapped,dc=example,dc=com'],
            $this->matchingDNs(Filters::equal('description', 'kept value')),
        );
        self::assertSame(
            ['cn=swapped,dc=example,dc=com'],
            $this->matchingDNs(Filters::equal('description', 'new value')),
        );
        self::assertSame(
            [],
            $this->matchingDNs(Filters::equal('description', 'old value')),
        );
    }

    public function test_a_modified_value_stops_matching_its_old_value_and_starts_matching_the_new(): void
    {
        $dn = new Dn('cn=drift,dc=example,dc=com');
        $this->subject->store(EntryFixture::withUuid(new Entry(
            $dn,
            new Attribute('cn', 'drift'),
            new Attribute('sn', 'before'),
            new Attribute('description', 'untouched'),
        )));

        $this->subject->store(EntryFixture::withUuid(new Entry(
            $dn,
            new Attribute('cn', 'drift'),
            new Attribute('sn', 'after'),
            new Attribute('description', 'untouched'),
        )));

        self::assertSame(
            [],
            $this->matchingDNs(Filters::equal('sn', 'before')),
        );
        self::assertSame(
            ['cn=drift,dc=example,dc=com'],
            $this->matchingDNs(Filters::equal('sn', 'after')),
        );
        // An attribute nobody touched must survive the partial rewrite.
        self::assertSame(
            ['cn=drift,dc=example,dc=com'],
            $this->matchingDNs(Filters::equal('description', 'untouched')),
        );
    }

    public function test_a_removed_attribute_stops_matching_after_a_modify(): void
    {
        $dn = new Dn('cn=shrink,dc=example,dc=com');
        $this->subject->store(EntryFixture::withUuid(new Entry(
            $dn,
            new Attribute('cn', 'shrink'),
            new Attribute('sn', 'gone'),
        )));

        $this->subject->store(EntryFixture::withUuid(new Entry(
            $dn,
            new Attribute('cn', 'shrink'),
        )));

        self::assertSame(
            [],
            $this->matchingDNs(Filters::equal('sn', 'gone')),
        );
        self::assertSame(
            [],
            $this->matchingDNs(Filters::present('sn')),
        );
    }

    public function test_an_update_reindexes_a_base_form_an_option_bearing_form_shares_a_name_with(): void
    {
        $dn = new Dn('cn=subtyped,dc=example,dc=com');
        $this->subject->store(EntryFixture::withUuid(new Entry(
            $dn,
            new Attribute('cn', 'subtyped'),
            new Attribute('mail', 'base@example.com'),
            new Attribute('mail;lang-en', 'tagged@example.com'),
        )));

        $this->subject->store(EntryFixture::withUuid(new Entry(
            $dn,
            new Attribute('cn', 'subtyped'),
            new Attribute('mail', 'replaced@example.com'),
            new Attribute('mail;lang-en', 'tagged@example.com'),
        )));

        self::assertSame(
            ['cn=subtyped,dc=example,dc=com'],
            $this->matchingDNs(Filters::equal('mail', 'replaced@example.com')),
        );
        self::assertSame(
            [],
            $this->matchingDNs(Filters::equal('mail', 'base@example.com')),
        );
        self::assertSame(
            ['cn=subtyped,dc=example,dc=com'],
            $this->matchingDNs(Filters::equal('mail', 'tagged@example.com')),
        );
    }

    public function test_store_writes_trigram_rows_for_indexed_attributes(): void
    {
        [$subject, $pdo] = $this->indexedWith(SubstringIndexMode::Trigram);

        $subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=Smith,dc=example,dc=com'),
            new Attribute('cn', 'Smith'),
        )));

        self::assertSame(
            1,
            $this->intQuery(
                $pdo,
                "SELECT COUNT(*) FROM entry_attribute_trigrams WHERE trigram = 'smi'",
            ),
        );
    }

    public function test_every_index_row_keeps_its_entrys_naming_context_through_writes_and_renames(): void
    {
        [$subject, $pdo] = $this->indexedWith(SubstringIndexMode::Trigram);
        $store = static function (
            string $dn,
            string $cn = 'named',
        ) use ($subject): void {
            $subject->store(EntryFixture::withUuid(new Entry(
                new Dn($dn),
                new Attribute(
                    'cn',
                    $cn,
                ),
            )));
        };
        $store('cn=early,o=acme');
        $store('ou=movable,dc=example,dc=com');
        $store('cn=leaf,ou=movable,dc=example,dc=com');
        $store('cn=x,ou=mid,o=top');
        $store('cn=c,cn=x,ou=mid,o=top');
        $store('o=acme');
        $store('o=top');

        $subject->renameSubtree(
            new Dn('ou=movable,dc=example,dc=com'),
            new Dn('ou=moved,dc=example,dc=com'),
        );
        $store(
            'cn=x,ou=mid,o=top',
            'renamed',
        );

        self::assertSame(
            [
                0,
                0,
                0,
            ],
            [
                $this->intQuery(
                    $pdo,
                    "SELECT COUNT(*) FROM entries e
                     LEFT JOIN naming_contexts nc ON nc.naming_context_id = e.naming_context_id
                     WHERE nc.lc_suffix IS NULL
                        OR (e.lc_dn <> nc.lc_suffix AND e.lc_dn NOT LIKE '%,' || nc.lc_suffix)",
                ),
                $this->intQuery(
                    $pdo,
                    'SELECT COUNT(*) FROM entry_attribute_values s JOIN entries e ON e.entry_id = s.owner_entry_id
                     WHERE s.naming_context_id <> e.naming_context_id',
                ),
                $this->intQuery(
                    $pdo,
                    'SELECT COUNT(*) FROM entry_attribute_trigrams t JOIN entries e ON e.entry_id = t.owner_entry_id
                     WHERE t.naming_context_id <> e.naming_context_id',
                ),
            ],
        );
    }

    public function test_store_keeps_the_prepared_value_only_where_the_index_reads_it(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        self::assertSame(
            [
                'cn' => 'smith',
                'description' => '',
            ],
            $this->originalValuesFor(SubstringIndexMode::Auto),
        );
    }

    public function test_store_omits_every_original_value_when_no_index_reads_them(): void
    {
        self::assertSame(
            [
                'cn' => '',
                'description' => '',
            ],
            $this->originalValuesFor(SubstringIndexMode::Trigram),
        );
    }

    public function test_updating_a_long_fts5_value_past_char_255_reindexes_it(): void
    {
        [$writer, $lister, $pdo] = $this->fts5Store();
        $prefix = str_repeat(
            'a',
            260,
        );
        $this->updateFts5Cn(
            $writer,
            [$prefix . ' oldtail'],
            [$prefix . ' newtail'],
        );

        self::assertSame(
            [[self::ALICE], 0, 1],
            [
                $this->matchingDNsWith(
                    $lister,
                    Filters::contains(
                        'cn',
                        'newtail',
                    ),
                ),
                $this->ftsMatchCount(
                    $pdo,
                    'oldtail',
                ),
                $this->ftsMatchCount(
                    $pdo,
                    'newtail',
                ),
            ],
        );
    }

    public function test_deleting_one_of_two_long_fts5_values_removes_only_the_deleted_row(): void
    {
        [$writer, $lister, $pdo] = $this->fts5Store();
        $prefix = str_repeat(
            'a',
            260,
        );
        $this->updateFts5Cn(
            $writer,
            [$prefix . ' alpha', $prefix . ' beta'],
            [$prefix . ' beta'],
        );

        self::assertSame(
            [[self::ALICE], [$prefix . ' beta'], 0, 1],
            [
                $this->matchingDNsWith(
                    $lister,
                    Filters::contains(
                        'cn',
                        'beta',
                    ),
                ),
                $this->sidecarOriginals(
                    $pdo,
                    'cn',
                ),
                $this->ftsMatchCount(
                    $pdo,
                    'alpha',
                ),
                $this->ftsMatchCount(
                    $pdo,
                    'beta',
                ),
            ],
        );
    }

    public function test_adding_a_colliding_long_fts5_value_keeps_both_searchable(): void
    {
        [$writer, $lister] = $this->fts5Store();
        $prefix = str_repeat(
            'a',
            260,
        );
        $this->updateFts5Cn(
            $writer,
            [$prefix . ' alpha'],
            [$prefix . ' alpha', $prefix . ' beta'],
        );

        self::assertSame(
            [[self::ALICE], [self::ALICE]],
            [
                $this->matchingDNsWith(
                    $lister,
                    Filters::contains(
                        'cn',
                        'alpha',
                    ),
                ),
                $this->matchingDNsWith(
                    $lister,
                    Filters::contains(
                        'cn',
                        'beta',
                    ),
                ),
            ],
        );
    }

    public function test_a_linked_value_is_kept_only_as_a_link(): void
    {
        $this->storeNamed('Alice');
        $this->storeAdminsNaming('cn=Alice,dc=example,dc=com');

        self::assertSame(
            1,
            $this->intQuery(
                $this->pdo,
                "SELECT COUNT(*) FROM entry_attribute_links WHERE attr_name_lower = 'member'",
            ),
        );
        self::assertSame(
            0,
            $this->intQuery(
                $this->pdo,
                "SELECT COUNT(*) FROM entry_attribute_values WHERE attr_name_lower = 'member'",
            ),
        );
    }

    /**
     * The SQL predicate has to answer the attribute's own EQUALITY rule, not a case-folded comparison.
     *
     * @param non-empty-string $attribute
     */
    #[DataProvider('rewrittenSpellingProvider')]
    public function test_a_value_matches_an_assertion_spelled_differently_under_its_matching_rule(
        string $attribute,
        string $stored,
        string $asserted,
    ): void {
        // A value naming an entry is kept as a reference to it, which only a stored entry can be.
        $this->storeNamed('Alice');
        $this->subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=spelling,dc=example,dc=com'),
            new Attribute('cn', 'spelling'),
            new Attribute($attribute, $stored),
        )));

        self::assertContains(
            'cn=spelling,dc=example,dc=com',
            $this->matchingDNs(Filters::equal($attribute, $asserted)),
        );
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function rewrittenSpellingProvider(): iterable
    {
        yield 'distinguishedNameMatch ignores RDN spacing and case' => [
            'member',
            'CN=Alice, DC=Example, DC=Com',
            'cn=alice,dc=example,dc=com',
        ];
        yield 'uniqueMemberMatch ignores RDN spacing and case' => [
            'uniqueMember',
            'CN=Alice, DC=Example, DC=Com',
            'cn=alice,dc=example,dc=com',
        ];
        yield 'telephoneNumberMatch ignores hyphens and spaces' => [
            'telephoneNumber',
            '+1-408-555-1212',
            '+1 408 555 1212',
        ];
        yield 'numericStringMatch ignores spaces' => [
            'x121Address',
            '1111 2222',
            '11112222',
        ];
    }

    #[DataProvider('sameInstantProvider')]
    public function test_a_generalized_time_value_matches_an_assertion_naming_the_same_instant(
        string $stored,
        string $asserted,
    ): void {
        $options = TestServerOptions::sqlite();
        $options->getSchemaConfig()
            ->addSource(SchemaResource::PasswordPolicy);

        $pdo = new RecordingPdo('sqlite::memory:');
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply($pdo);
        $container = KeyedNamingContexts::in(Container::forServer(
            $options,
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($pdo)],
        ));

        $container->get(EntryWriter::class)->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=stamped,dc=example,dc=com'),
            new Attribute('cn', 'stamped'),
            new Attribute(
                'pwdChangedTime',
                $stored,
            ),
        )));

        self::assertSame(
            ['cn=stamped,dc=example,dc=com'],
            $this->matchingDNsWith(
                $container->get(EntryLister::class),
                Filters::equal(
                    'pwdChangedTime',
                    $asserted,
                ),
            ),
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function sameInstantProvider(): iterable
    {
        yield 'a local time and its UTC form' => [
            '20260101070000-0500',
            '20260101120000Z',
        ];
        yield 'a fraction of an hour and the minutes it names' => [
            '2026010112.5Z',
            '20260101123000Z',
        ];
        yield 'a fraction of a minute and the seconds it names' => [
            '202601011230,25Z',
            '20260101123015Z',
        ];
        yield 'seven fraction digits and the microseconds they hold' => [
            '20260101120000.1234567Z',
            '20260101120000.123456Z',
        ];
    }

    public function test_a_value_naming_a_missing_entry_is_parked_rather_than_refused(): void
    {
        $this->storeAdminsNaming('cn=Ghost,dc=example,dc=com');

        self::assertSame(
            ['member'],
            $this->links->unresolvedReferences(new Dn('cn=Admins,dc=example,dc=com')),
        );
        self::assertNull(
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))?->get('member'),
        );
    }

    public function test_a_delta_adds_a_member_without_the_entry_carrying_the_attribute(): void
    {
        $this->storeNamed('Bob');
        $this->storeNamed('Carol');
        $this->storeAdminsNaming('cn=Bob,dc=example,dc=com');

        $this->subject->store(
            $this->admins(),
            links: new LinkDelta(added: ['member' => ['cn=Carol,dc=example,dc=com']]),
        );

        self::assertEqualsCanonicalizing(
            ['cn=Bob,dc=example,dc=com', 'cn=Carol,dc=example,dc=com'],
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))
                ?->get('member')
                ?->getValues(),
        );
    }

    public function test_an_untouched_write_keeps_the_members_the_entry_was_read_without(): void
    {
        $this->storeNamed('Bob');
        $this->storeNamed('Carol');
        $this->storeAdminsNaming(
            'cn=Bob,dc=example,dc=com',
            'cn=Carol,dc=example,dc=com',
        );
        $group = $this->admins();
        $group->set('description', 'Renamed');

        $this->subject->store(
            $group,
            links: LinkDelta::untouched(),
        );

        $stored = $this->reader->find(new Dn('cn=admins,dc=example,dc=com'));

        self::assertEqualsCanonicalizing(
            ['cn=Bob,dc=example,dc=com', 'cn=Carol,dc=example,dc=com'],
            $stored?->get('member')?->getValues(),
        );
        self::assertSame(
            'Renamed',
            $stored?->get('description')?->firstValue(),
        );
    }

    public function test_a_delta_removes_only_the_member_it_names(): void
    {
        $this->storeNamed('Bob');
        $this->storeNamed('Carol');
        $this->storeAdminsNaming(
            'cn=Bob,dc=example,dc=com',
            'cn=Carol,dc=example,dc=com',
        );

        $this->subject->store(
            $this->admins(),
            links: new LinkDelta(removed: ['member' => ['cn=Bob,dc=example,dc=com']]),
        );

        self::assertSame(
            ['cn=Carol,dc=example,dc=com'],
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))
                ?->get('member')
                ?->getValues(),
        );
    }

    public function test_a_delta_adding_a_missing_entry_parks_it_rather_than_linking_it(): void
    {
        $this->storeNamed('Bob');
        $this->storeAdminsNaming('cn=Bob,dc=example,dc=com');

        $this->subject->store(
            $this->admins(),
            links: new LinkDelta(added: ['member' => ['cn=Ghost,dc=example,dc=com']]),
        );

        self::assertSame(
            ['member'],
            $this->links->unresolvedReferences(new Dn('cn=Admins,dc=example,dc=com')),
        );
        self::assertSame(
            ['cn=Bob,dc=example,dc=com'],
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))
                ?->get('member')
                ?->getValues(),
        );
    }

    public function test_a_parked_value_is_linked_once_its_target_is_added(): void
    {
        $this->storeAdminsNaming('cn=Ghost,dc=example,dc=com');

        $this->subject->insert(EntryFixture::withUuid(new Entry(
            new Dn('cn=Ghost,dc=example,dc=com'),
            new Attribute('cn', 'Ghost'),
        )));

        self::assertSame(
            ['cn=Ghost,dc=example,dc=com'],
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))
                ?->get('member')
                ?->getValues(),
        );
        self::assertSame(
            [],
            $this->links->unresolvedReferences(new Dn('cn=Admins,dc=example,dc=com')),
        );
    }

    public function test_the_first_unresolved_reference_names_the_stored_entry_and_its_attribute(): void
    {
        $this->storeAdminsNaming('cn=Ghost,dc=example,dc=com');

        $unresolved = $this->links->firstUnresolvedReference();

        self::assertSame(
            [
                'cn=Admins,dc=example,dc=com',
                'member',
            ],
            [
                $unresolved?->owner->toString(),
                $unresolved?->attribute,
            ],
        );
    }

    public function test_no_reference_is_unresolved_once_its_target_is_added(): void
    {
        $this->storeAdminsNaming('cn=Ghost,dc=example,dc=com');

        $this->subject->insert(EntryFixture::withUuid(new Entry(
            new Dn('cn=Ghost,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Ghost',
            ),
        )));

        self::assertNull($this->links->firstUnresolvedReference());
    }

    public function test_a_parked_value_is_linked_once_a_rename_puts_its_target_there(): void
    {
        $this->storeNamed('Ghoul');
        $this->storeAdminsNaming('cn=Ghost,dc=example,dc=com');

        $this->subject->renameSubtree(
            new Dn('cn=Ghoul,dc=example,dc=com'),
            new Dn('cn=Ghost,dc=example,dc=com'),
        );

        self::assertSame(
            ['cn=Ghost,dc=example,dc=com'],
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))
                ?->get('member')
                ?->getValues(),
        );
    }

    public function test_a_linked_value_follows_the_target_through_a_rename(): void
    {
        $this->linkAdminsToBob();

        $this->subject->renameSubtree(
            new Dn('cn=bob,dc=example,dc=com'),
            new Dn('cn=Robert,dc=example,dc=com'),
        );

        self::assertSame(
            ['cn=Robert,dc=example,dc=com'],
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))
                ?->get('member')
                ?->getValues(),
        );
    }

    public function test_deleting_the_target_removes_it_from_the_linked_attribute(): void
    {
        $this->linkAdminsToBob();

        $this->subject->remove(new Dn('cn=bob,dc=example,dc=com'));

        self::assertNull(
            $this->reader->find(new Dn('cn=admins,dc=example,dc=com'))?->get('member'),
        );
    }

    public function test_the_descendants_of_an_entry_are_read_without_their_attributes_or_members(): void
    {
        $this->linkAdminsToBob();
        $subtree = new SubtreeEnumerator($this->lister);
        $attributes = [];

        foreach ($subtree->descendantsOf(new Dn(self::BASE)) as $entry) {
            $attributes[$entry->getDn()->normalizedString()] = array_map(
                static fn(Attribute $attribute): string => $attribute->getName(),
                $entry->getAttributes(),
            );
        }
        ksort($attributes);

        self::assertSame(
            [
                'cn=admins,dc=example,dc=com' => ['entryUUID'],
                'cn=bob,dc=example,dc=com' => ['entryUUID'],
            ],
            $attributes,
        );
    }

    protected function uidLinkStorage(): StorageConfigInterface
    {
        return PdoConfig::forSqlite(':memory:');
    }

    protected function backlinkHolderStorage(): StorageConfigInterface
    {
        return PdoConfig::forSqlite(':memory:');
    }

    protected function makeStorageContainer(Entry ...$entries): Container
    {
        $pdo = new RecordingPdo('sqlite::memory:');
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply($pdo);

        $container = KeyedNamingContexts::in(Container::forServer(
            TestServerOptions::sqlite(),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($pdo)],
        ));
        $writer = $container->get(EntryWriter::class);

        foreach (EntryFixture::allWithUuid(...$entries) as $entry) {
            $writer->store($entry);
        }

        return $container;
    }

    private function storeAdminsNaming(string ...$members): void
    {
        $group = $this->admins();
        $group->set('member', ...$members);

        $this->subject->store(EntryFixture::withUuid($group));
    }

    /**
     * The group as a delta write carries it: without the attribute the delta changes.
     */
    private function admins(): Entry
    {
        return EntryFixture::withUuid(new Entry(
            new Dn('cn=Admins,dc=example,dc=com'),
            new Attribute('cn', 'Admins'),
        ));
    }

    /**
     * cn=Admins holding cn=Bob as a linked member.
     */
    private function linkAdminsToBob(): void
    {
        $this->storeNamed('Bob');
        $this->storeNamed('Admins');
        $this->linkTogether(
            $this->pdo,
            'cn=admins,dc=example,dc=com',
            'cn=bob,dc=example,dc=com',
        );
    }

    private function replicaWriter(): EntryWriter
    {
        return Container::forServer(
            TestServerOptions::replicaOn(PdoConfig::forSqlite(':memory:')),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo)],
        )->get(EntryWriter::class);
    }

    private function storeAll(
        EntryWriter $writer,
        string ...$entryDNs,
    ): void {
        foreach ($entryDNs as $dn) {
            $writer->store(EntryFixture::withUuid(new Entry(new Dn($dn))));
        }
    }

    private function storeNamed(string $cn): Dn
    {
        $dn = new Dn("cn={$cn},dc=example,dc=com");
        $this->subject->store(EntryFixture::withUuid(new Entry(
            $dn,
            new Attribute('cn', $cn),
        )));

        return $dn->normalize();
    }

    private function storeDescribed(
        string $cn,
        string ...$descriptions,
    ): void {
        $this->subject->store(EntryFixture::withUuid(new Entry(
            new Dn("cn={$cn},dc=example,dc=com"),
            new Attribute('cn', $cn),
            new Attribute('description', ...$descriptions),
        )));
    }

    /**
     * @return list<string>
     */
    private function values(
        string $prefix,
        int $count,
    ): array {
        return array_map(
            static fn(int $i): string => "{$prefix} {$i}",
            range(1, $count),
        );
    }

    /**
     * @return list<string>
     */
    private function matchingDNs(FilterInterface $filter): array
    {
        return $this->matchingDNsWith(
            $this->lister,
            $filter,
        );
    }

    /**
     * @return list<string>
     */
    private function matchingDNsWith(
        EntryLister $lister,
        FilterInterface $filter,
    ): array {
        $options = new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(self::BASE),
                subtree: true,
            ),
            filter: $filter,
        );
        $entryDNs = [];
        foreach ($lister->list($options)->entries() as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
        }

        return $entryDNs;
    }

    /**
     * Tuples in the largest sidecar insert prepared so far, or zero when none was, which bounds the placeholder count.
     */
    private function widestSidecarInsert(): int
    {
        $widest = 0;

        foreach ($this->pdo->preparedMatching('INSERT INTO entry_attribute_values') as $sql) {
            $widest = max(
                $widest,
                substr_count(
                    $sql,
                    '(?, ?, ?, ?, ?)',
                ),
            );
        }

        return $widest;
    }

    /**
     * A writer and recording connection configured with the trigram substring index.
     *
     * @return array{EntryWriter, RecordingPdo}
     */
    private function recordingTrigramWriter(): array
    {
        $pdo = new RecordingPdo('sqlite::memory:');
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply(
            $pdo,
            new TrigramSubstringIndex(),
        );

        $container = KeyedNamingContexts::in(Container::forServer(
            TestServerOptions::forStorage(
                PdoConfig::forSqlite(':memory:')
                    ->setSubstringIndexMode(SubstringIndexMode::Trigram),
            ),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($pdo)],
        ));

        return [
            $container->get(EntryWriter::class),
            $pdo,
        ];
    }

    /**
     * @param list<string> $before
     * @param list<string> $after
     */
    private function updateFts5Cn(
        EntryWriter $writer,
        array $before,
        array $after,
    ): void {
        $entry = EntryFixture::withUuid(new Entry(
            new Dn(self::ALICE),
            new Attribute(
                'cn',
                ...$before,
            ),
        ));
        $writer->insert($entry);

        $updated = $entry->makeCopy();
        $updated->set(
            'cn',
            ...$after,
        );
        $writer->store($updated);
    }

    /**
     * A writer, lister and connection over a fresh SQLite database using FTS5 substring indexing.
     *
     * @return array{EntryWriter, EntryLister, PDO}
     */
    private function fts5Store(): array
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }
        $container = KeyedNamingContexts::in(Container::forServer(TestServerOptions::forStorage(
            PdoConfig::forSqlite(':memory:')
                ->setSubstringIndexMode(SubstringIndexMode::Auto),
        )));

        return [
            $container->get(EntryWriter::class),
            $container->get(EntryLister::class),
            $container->get(PdoConnectionProviderInterface::class)->get(),
        ];
    }

    /**
     * A writer and its connection over a fresh database set up for the given substring index mode.
     *
     * @return array{EntryWriter, PDO}
     */
    private function indexedWith(SubstringIndexMode $mode): array
    {
        $container = KeyedNamingContexts::in(Container::forServer(TestServerOptions::forStorage(
            PdoConfig::forSqlite(':memory:')
                ->setSubstringIndexMode($mode),
        )));

        return [
            $container->get(EntryWriter::class),
            $container->get(PdoConnectionProviderInterface::class)->get(),
        ];
    }

    /**
     * The sidecar's value_original per attribute, for an entry holding one indexed and one unindexed attribute.
     *
     * @return array<string, string>
     */
    private function originalValuesFor(SubstringIndexMode $mode): array
    {
        [$subject, $pdo] = $this->indexedWith($mode);
        $subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=Smith,dc=example,dc=com'),
            new Attribute('cn', 'Smith'),
            new Attribute('description', 'Not an indexed attribute'),
        )));

        $rows = $pdo->query(
            "SELECT attr_name_lower, value_original FROM entry_attribute_values
             WHERE attr_name_lower IN ('cn', 'description')",
        );
        self::assertNotFalse($rows);

        $found = [];
        foreach ($rows->fetchAll(PDO::FETCH_NUM) as $row) {
            self::assertIsArray($row);
            self::assertIsString($row[0]);
            self::assertIsString($row[1]);
            $found[$row[0]] = $row[1];
        }
        ksort($found);

        return $found;
    }

    private function entryIdOf(string $dn): mixed
    {
        $statement = $this->pdo->prepare('SELECT entry_id FROM entries WHERE lc_dn = ?');
        self::assertNotFalse($statement);
        $statement->execute([(new Dn($dn))->normalizedString()]);

        return $statement->fetchColumn();
    }

    private function entryUuidColumnOf(string $dn): mixed
    {
        $statement = $this->pdo->prepare('SELECT entry_uuid FROM entries WHERE lc_dn = ?');
        self::assertNotFalse($statement);
        $statement->execute([(new Dn($dn))->normalizedString()]);

        return $statement->fetchColumn();
    }

    private function intQuery(
        PDO $pdo,
        string $sql,
    ): int {
        $statement = $pdo->query($sql);
        self::assertNotFalse($statement);

        $value = $statement->fetchColumn();
        self::assertIsNumeric($value);

        return (int) $value;
    }
}
