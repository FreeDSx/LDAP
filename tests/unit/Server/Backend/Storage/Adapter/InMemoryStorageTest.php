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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\MissingEntryUuidException;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\ChildDnsStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\EntriesAtStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\EntryIdentityStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\FailingTransactionListener;
use Tests\Support\FreeDSx\Ldap\Storage\LinkedUidStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\RecordingTransactionListener;
use Tests\Support\FreeDSx\Ldap\Storage\SubtreeRenameStorageContractTests;
use Tests\Support\FreeDSx\Ldap\Storage\SubtreeWalkStorageContractTests;

final class InMemoryStorageTest extends TestCase
{
    use ChildDnsStorageContractTests;
    use EntriesAtStorageContractTests;
    use EntryIdentityStorageContractTests;
    use LinkedUidStorageContractTests;
    use ServerContainerTrait;
    use SubtreeRenameStorageContractTests;
    use SubtreeWalkStorageContractTests;

    private InMemoryStorage $subject;

    private Entry $alice;

    protected function setUp(): void
    {
        $this->alice = new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alice'),
        );
        $this->subject = EntryFixture::inMemoryStorage($this->alice);
    }

    public function test_find_returns_entry_by_norm_dn(): void
    {
        $entry = $this->subject->find(new Dn('cn=alice,dc=example,dc=com'));

        self::assertNotNull($entry);
        self::assertSame(
            'cn=Alice,dc=example,dc=com',
            $entry->getDn()->toString(),
        );
    }

    public function test_atomic_discards_entries_stored_before_a_failure(): void
    {
        $bob = EntryFixture::withUuid(new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn', 'Bob'),
        ));

        try {
            $this->subject->atomic(function () use ($bob): void {
                $this->subject->store($bob);

                throw new RuntimeException('failed part way through');
            });
        } catch (RuntimeException) {
        }

        self::assertNull(
            $this->subject->find(new Dn('cn=Bob,dc=example,dc=com')),
            'A seed failing on entry N must not leave the ones before it behind.',
        );
    }

    public function test_atomic_discards_a_modification_made_in_place(): void
    {
        try {
            $this->subject->atomic(function (): void {
                $this->subject->find(new Dn('cn=Alice,dc=example,dc=com'))
                    ?->set(new Attribute('cn', 'Changed'));

                throw new RuntimeException('failed part way through');
            });
        } catch (RuntimeException) {
        }

        self::assertSame(
            ['Alice'],
            $this->subject->find(new Dn('cn=Alice,dc=example,dc=com'))?->get('cn')?->getValues(),
        );
    }

    public function test_atomic_keeps_its_changes_when_the_operation_succeeds(): void
    {
        $bob = EntryFixture::withUuid(new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn', 'Bob'),
        ));

        $this->subject->atomic(function () use ($bob): void {
            $this->subject->store($bob);
        });

        self::assertNotNull($this->subject->find(new Dn('cn=Bob,dc=example,dc=com')));
    }

    public function test_it_takes_no_listener_outside_a_transaction(): void
    {
        self::assertFalse($this->subject->listen(
            $this,
            new RecordingTransactionListener(),
        ));
    }

    public function test_a_listener_added_in_a_nested_transaction_hears_the_outermost_commit(): void
    {
        $listener = new RecordingTransactionListener();

        $this->subject->atomic(function () use ($listener): void {
            $this->subject->atomic(function () use ($listener): void {
                $this->subject->listen(
                    $this,
                    $listener,
                );
            });
        });

        self::assertSame(
            ['beforeCommit', 'afterCommit'],
            $listener->heard,
        );
    }

    public function test_a_listener_failing_before_the_commit_rolls_the_transaction_back(): void
    {
        $listener = new FailingTransactionListener();
        $bob = EntryFixture::withUuid(new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute(
                'cn',
                'Bob',
            ),
        ));

        try {
            $this->subject->atomic(function () use ($listener, $bob): void {
                $this->subject->store($bob);
                $this->subject->listen(
                    $this,
                    $listener,
                );
            });
            self::fail('The listener should have refused the commit.');
        } catch (RuntimeException) {
        }

        self::assertSame(
            [null, ['afterRollback']],
            [
                $this->subject->find(new Dn('cn=Bob,dc=example,dc=com')),
                $listener->heard,
            ],
        );
    }

    public function test_a_listener_hears_only_the_rollback_of_a_failed_transaction(): void
    {
        $listener = new RecordingTransactionListener();

        try {
            $this->subject->atomic(function () use ($listener): void {
                $this->subject->listen(
                    $this,
                    $listener,
                );

                throw new RuntimeException('application failure');
            });
        } catch (RuntimeException) {
        }

        self::assertSame(
            ['afterRollback'],
            $listener->heard,
        );
    }

    public function test_a_delta_applies_against_the_members_already_stored(): void
    {
        $this->subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            ['cn' => ['admins'], 'member' => ['cn=bob,dc=ex,dc=com', 'cn=carol,dc=ex,dc=com']],
        )));

        // The entry a delta write carries no longer holds the attribute the delta changes.
        $this->subject->store(
            EntryFixture::withUuid(Entry::fromArray('cn=admins,dc=ex,dc=com', ['cn' => ['admins']])),
            links: new LinkDelta(
                added: ['member' => ['cn=dan,dc=ex,dc=com']],
                removed: ['member' => ['cn=bob,dc=ex,dc=com']],
            ),
        );

        self::assertSame(
            ['cn=carol,dc=ex,dc=com', 'cn=dan,dc=ex,dc=com'],
            $this->subject->find(new Dn('cn=admins,dc=ex,dc=com'))
                ?->get('member')
                ?->getValues(),
        );
    }

    public function test_a_delta_removes_a_member_named_in_another_spelling(): void
    {
        $this->subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            [
                'cn' => ['admins'],
                'member' => ['cn=bob,dc=ex,dc=com', 'cn=carol,dc=ex,dc=com'],
            ],
        )));

        $this->subject->store(
            EntryFixture::withUuid(Entry::fromArray(
                'cn=admins,dc=ex,dc=com',
                ['cn' => ['admins']],
            )),
            links: new LinkDelta(removed: ['member' => ['CN=Bob, DC=ex, DC=com']]),
        );

        self::assertSame(
            ['cn=carol,dc=ex,dc=com'],
            $this->subject->find(new Dn('cn=admins,dc=ex,dc=com'))
                ?->get('member')
                ?->getValues(),
        );
    }

    public function test_a_delta_emptying_an_attribute_drops_it(): void
    {
        $this->subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            ['cn' => ['admins'], 'member' => ['cn=bob,dc=ex,dc=com']],
        )));

        $this->subject->store(
            EntryFixture::withUuid(Entry::fromArray('cn=admins,dc=ex,dc=com', ['cn' => ['admins']])),
            links: new LinkDelta(removed: ['member' => ['cn=bob,dc=ex,dc=com']]),
        );

        self::assertNull(
            $this->subject->find(new Dn('cn=admins,dc=ex,dc=com'))?->get('member'),
        );
    }

    public function test_an_untouched_write_keeps_the_members_the_entry_was_read_without(): void
    {
        $schema = SchemaResource::Core->load();
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes($schema),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            ['cn' => ['admins'], 'member' => ['cn=bob,dc=ex,dc=com']],
        )));

        $subject->store(
            EntryFixture::withUuid(Entry::fromArray(
                'cn=admins,dc=ex,dc=com',
                ['cn' => ['admins'], 'description' => ['Renamed']],
            )),
            links: LinkDelta::untouched(),
        );
        $stored = $subject->find(new Dn('cn=admins,dc=ex,dc=com'));

        self::assertSame(
            ['cn=bob,dc=ex,dc=com'],
            array_values($stored?->get('member')?->getValues() ?? []),
        );
        self::assertSame(
            'Renamed',
            $stored?->get('description')?->firstValue(),
        );
    }

    public function test_a_replacing_entry_does_not_inherit_the_members_of_the_entry_it_replaces(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            ['cn' => ['admins'], 'member' => ['cn=bob,dc=ex,dc=com']],
        )));

        $subject->store(
            Entry::fromArray(
                'cn=admins,dc=ex,dc=com',
                ['cn' => ['admins'], 'entryUUID' => ['a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d']],
            ),
            links: LinkDelta::untouched(),
        );

        self::assertNull($subject->find(new Dn('cn=admins,dc=ex,dc=com'))?->get('member'));
    }

    public function test_an_entry_written_whole_holds_its_linked_attributes_under_their_schema_names(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );

        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=alice,dc=ex,dc=com',
            ['cn' => ['alice'], 'SEEALSO' => ['cn=bob,dc=ex,dc=com']],
        )));

        self::assertSame(
            'seeAlso',
            $subject->find(new Dn('cn=alice,dc=ex,dc=com'))?->get('seeAlso')?->getName(),
        );
    }

    public function test_a_delta_holds_the_attribute_it_changes_under_its_schema_name(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=alice,dc=ex,dc=com',
            ['cn' => ['alice'], 'seeAlso' => ['cn=bob,dc=ex,dc=com']],
        )));

        $subject->store(
            EntryFixture::withUuid(Entry::fromArray(
                'cn=alice,dc=ex,dc=com',
                ['cn' => ['alice']],
            )),
            links: new LinkDelta(added: ['seealso' => ['cn=carol,dc=ex,dc=com']]),
        );

        self::assertSame(
            'seeAlso',
            $subject->find(new Dn('cn=alice,dc=ex,dc=com'))?->get('seeAlso')?->getName(),
        );
    }

    public function test_every_value_a_linked_attribute_holds_is_read(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            ['cn' => ['admins'], 'member' => ['cn=alice,dc=ex,dc=com', 'cn=bob,dc=ex,dc=com']],
        )));

        self::assertSame(
            ['cn=alice,dc=ex,dc=com', 'cn=bob,dc=ex,dc=com'],
            $subject->linkValues(
                new Dn('cn=admins,dc=ex,dc=com'),
                'member',
            ),
        );
    }

    public function test_every_entry_naming_a_backlink_is_read(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );

        $groups = [
            'admins' => 'cn=bob,dc=ex,dc=com',
            'staff' => 'cn=bob,dc=ex,dc=com',
            'guests' => 'cn=carol,dc=ex,dc=com',
        ];

        foreach ($groups as $group => $member) {
            $subject->store(EntryFixture::withUuid(Entry::fromArray(
                "cn={$group},dc=ex,dc=com",
                ['cn' => [$group], 'member' => [$member]],
            )));
        }

        self::assertSame(
            ['cn=admins,dc=ex,dc=com', 'cn=staff,dc=ex,dc=com'],
            $subject->linkValues(
                new Dn('CN=Bob,DC=ex,DC=com'),
                'memberOf',
            ),
        );
    }

    public function test_an_untouched_write_holds_the_kept_values_under_their_schema_name(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=alice,dc=ex,dc=com',
            ['cn' => ['alice'], 'seeAlso' => ['cn=bob,dc=ex,dc=com']],
        )));

        $subject->store(
            EntryFixture::withUuid(Entry::fromArray(
                'cn=alice,dc=ex,dc=com',
                ['cn' => ['alice'], 'description' => ['Renamed']],
            )),
            links: LinkDelta::untouched(),
        );

        self::assertSame(
            'seeAlso',
            $subject->find(new Dn('cn=alice,dc=ex,dc=com'))?->get('seeAlso')?->getName(),
        );
    }

    public function test_find_returns_null_for_unknown_norm_dn(): void
    {
        self::assertNull($this->subject->find(new Dn('cn=nobody,dc=example,dc=com')));
    }

    public function test_find_matches_whitespace_and_case_variant_dn(): void
    {
        $entry = $this->subject->find(new Dn('CN = Alice , dc=example , dc=com'));

        self::assertNotNull($entry);
        self::assertSame(
            'cn=Alice,dc=example,dc=com',
            $entry->getDn()->toString(),
        );
    }

    public function test_list_skips_an_excluded_reserved_context(): void
    {
        $storage = new InMemoryStorage();
        $storage->store(EntryFixture::withUuid(Entry::fromArray(
            'dc=example,dc=com',
            ['objectClass' => ['domain'], 'dc' => ['example']],
        )));
        $storage->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=config',
            ['objectClass' => ['top'], 'cn' => ['config']],
        )));
        $storage->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=server,cn=config',
            ['objectClass' => ['top'], 'cn' => ['server']],
        )));

        $entries = iterator_to_array($storage->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(''),
                subtree: true,
                excludedSuffixes: [new Dn('cn=config')],
            ),
            filter: new AndFilter(),
        ))->entries());
        $dns = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            $entries,
        );

        self::assertContains(
            'dc=example,dc=com',
            $dns,
        );
        self::assertNotContains(
            'cn=config',
            $dns,
        );
        self::assertNotContains(
            'cn=server,cn=config',
            $dns,
        );
    }

    public function test_list_returns_all_entries(): void
    {
        $entries = iterator_to_array($this->subject->list(StorageListOptions::matchAll(new Dn(''), true))->entries());

        self::assertCount(
            1,
            $entries,
        );
        self::assertSame(
            'cn=Alice,dc=example,dc=com',
            $entries[0]->getDn()->toString(),
        );
    }

    public function test_list_single_level_returns_direct_children_only(): void
    {
        $parent = new Entry(new Dn('dc=example,dc=com'), new Attribute('dc', 'example'));
        $child = new Entry(new Dn('cn=Bob,dc=example,dc=com'), new Attribute('cn', 'Bob'));
        $grandchild = new Entry(new Dn('cn=Sub,cn=Bob,dc=example,dc=com'), new Attribute('cn', 'Sub'));
        $storage = EntryFixture::inMemoryStorage(
            $parent,
            $child,
            $grandchild,
        );

        $entries = iterator_to_array($storage->list(StorageListOptions::matchAll(new Dn('dc=example,dc=com'), false))->entries());

        self::assertCount(
            1,
            $entries,
        );
        self::assertSame(
            'cn=Bob,dc=example,dc=com',
            $entries[0]->getDn()->toString(),
        );
    }

    public function test_list_single_level_finds_the_child_of_a_parent_whose_value_reads_as_an_escape(): void
    {
        $storage = EntryFixture::inMemoryStorage(
            Entry::fromArray(
                'dc=example,dc=com',
                ['dc' => 'example'],
            ),
            Entry::fromArray(
                'cn=A,dc=example,dc=com',
                ['cn' => 'A'],
            ),
            Entry::fromArray(
                'cn=\5c41,dc=example,dc=com',
                ['cn' => '\41'],
            ),
            Entry::fromArray(
                'cn=Kid,cn=\5c41,dc=example,dc=com',
                ['cn' => 'Kid'],
            ),
        );

        $entries = iterator_to_array($storage->list(StorageListOptions::matchAll(
            new Dn('cn=\5c41,dc=example,dc=com'),
            false,
        ))->entries());

        self::assertSame(
            ['cn=Kid,cn=\5c41,dc=example,dc=com'],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $entries,
            ),
        );
    }

    public function test_a_parent_whose_value_reads_as_an_escape_has_children(): void
    {
        $storage = EntryFixture::inMemoryStorage(
            Entry::fromArray(
                'cn=A,dc=example,dc=com',
                ['cn' => 'A'],
            ),
            Entry::fromArray(
                'cn=\5c41,dc=example,dc=com',
                ['cn' => '\41'],
            ),
            Entry::fromArray(
                'cn=Kid,cn=\5c41,dc=example,dc=com',
                ['cn' => 'Kid'],
            ),
        );

        self::assertTrue($storage->hasChildren(new Dn('cn=\5c41,dc=example,dc=com')));
        self::assertFalse($storage->hasChildren(new Dn('cn=A,dc=example,dc=com')));
    }

    public function test_list_recursive_includes_base_and_descendants(): void
    {
        $parent = new Entry(new Dn('dc=example,dc=com'), new Attribute('dc', 'example'));
        $child = new Entry(new Dn('cn=Bob,dc=example,dc=com'), new Attribute('cn', 'Bob'));
        $grandchild = new Entry(new Dn('cn=Sub,cn=Bob,dc=example,dc=com'), new Attribute('cn', 'Sub'));
        $storage = EntryFixture::inMemoryStorage(
            $parent,
            $child,
            $grandchild,
        );

        $entries = iterator_to_array(
            $storage->list(StorageListOptions::matchAll(
                new Dn('dc=example,dc=com'),
                true,
            ))->entries(),
        );

        $dns = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            $entries,
        );

        self::assertContains(
            'dc=example,dc=com',
            $dns,
        );
        self::assertContains(
            'cn=Bob,dc=example,dc=com',
            $dns,
        );
        self::assertContains(
            'cn=Sub,cn=Bob,dc=example,dc=com',
            $dns,
        );
        self::assertCount(
            3,
            $entries,
        );
    }

    public function test_list_subtree_does_not_match_string_suffix_collision(): void
    {
        // The escaped comma in the RDN value would let a naive str_ends_with
        // match consider this entry a descendant of "John,dc=example,dc=com",
        // even though its actual parent is "dc=example,dc=com".
        $entry = new Entry(
            new Dn('cn=Doe\,John,dc=example,dc=com'),
            new Attribute('cn', 'Doe,John'),
        );
        $storage = EntryFixture::inMemoryStorage($entry);

        $entries = iterator_to_array($storage->list(StorageListOptions::matchAll(
            new Dn('John,dc=example,dc=com'),
            true,
        ))->entries());

        self::assertCount(
            0,
            $entries,
        );
    }

    public function test_has_children_returns_true_when_children_exist(): void
    {
        $parent = new Entry(new Dn('dc=example,dc=com'), new Attribute('dc', 'example'));
        $child = new Entry(new Dn('cn=Alice,dc=example,dc=com'), new Attribute('cn', 'Alice'));
        $storage = EntryFixture::inMemoryStorage(
            $parent,
            $child,
        );

        self::assertTrue($storage->hasChildren(new Dn('dc=example,dc=com')));
    }

    public function test_has_children_returns_false_for_leaf_entry(): void
    {
        self::assertFalse($this->subject->hasChildren(new Dn('cn=alice,dc=example,dc=com')));
    }

    public function test_store_adds_entry(): void
    {
        $this->subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn', 'Bob'),
        )));

        self::assertNotNull($this->subject->find(new Dn('cn=bob,dc=example,dc=com')));
    }

    public function test_store_refuses_an_entry_without_an_entry_uuid(): void
    {
        self::expectException(MissingEntryUuidException::class);

        $this->subject->store(new Entry(
            new Dn('cn=Bob,dc=example,dc=com'),
            new Attribute('cn', 'Bob'),
        ));
    }

    public function test_store_replaces_existing_entry(): void
    {
        $this->subject->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Alicia'),
        )));

        $entry = $this->subject->find(new Dn('cn=alice,dc=example,dc=com'));

        self::assertNotNull($entry);
        self::assertSame(
            ['Alicia'],
            $entry->get('cn')?->getValues(),
        );
    }

    public function test_remove_deletes_entry(): void
    {
        $this->subject->remove(new Dn('cn=alice,dc=example,dc=com'));

        self::assertNull($this->subject->find(new Dn('cn=alice,dc=example,dc=com')));
    }

    public function test_remove_all_counts_only_the_entries_it_found(): void
    {
        self::assertSame(
            1,
            $this->subject->removeAll([
                (new Dn('cn=alice,dc=example,dc=com'))->normalize(),
                (new Dn('cn=nobody,dc=example,dc=com'))->normalize(),
            ]),
        );
        self::assertNull($this->subject->find(new Dn('cn=alice,dc=example,dc=com')));
    }

    public function test_remove_is_noop_for_unknown_norm_dn(): void
    {
        $this->subject->remove(new Dn('cn=nobody,dc=example,dc=com'));

        self::assertCount(
            1,
            iterator_to_array(
                $this->subject->list(
                    StorageListOptions::matchAll(
                        new Dn(''),
                        true,
                    ),
                )->entries(),
            ),
        );
    }

    public function test_constructor_normalises_dn_keys(): void
    {
        $storage = EntryFixture::inMemoryStorage(new Entry(
            new Dn('CN=ALICE,DC=EXAMPLE,DC=COM'),
            new Attribute('cn', 'Alice'),
        ));

        self::assertNotNull($storage->find(new Dn('cn=alice,dc=example,dc=com')));
    }

    public function test_empty_constructor_creates_empty_storage(): void
    {
        $storage = new InMemoryStorage();

        self::assertCount(
            0,
            iterator_to_array($storage->list(StorageListOptions::matchAll(new Dn(''), true))->entries()),
        );
    }

    public function test_list_with_zero_time_limit_returns_all_entries(): void
    {
        $parent = new Entry(new Dn('dc=example,dc=com'), new Attribute('dc', 'example'));
        $child = new Entry(new Dn('cn=Bob,dc=example,dc=com'), new Attribute('cn', 'Bob'));
        $storage = EntryFixture::inMemoryStorage(
            $parent,
            $child,
        );

        $entries = iterator_to_array(
            $storage->list(StorageListOptions::matchAll(
                new Dn('dc=example,dc=com'),
                true,
            ))->entries(),
        );

        self::assertCount(2, $entries);
    }

    public function test_list_with_positive_time_limit_returns_entries_when_within_deadline(): void
    {
        $parent = new Entry(new Dn('dc=example,dc=com'), new Attribute('dc', 'example'));
        $child = new Entry(new Dn('cn=Bob,dc=example,dc=com'), new Attribute('cn', 'Bob'));
        $storage = EntryFixture::inMemoryStorage(
            $parent,
            $child,
        );

        $entries = iterator_to_array(
            $storage->list(StorageListOptions::matchAll(
                new Dn('dc=example,dc=com'),
                true,
                deadline: microtime(true) + 60,
            ))->entries(),
        );

        self::assertCount(2, $entries);
    }

    public function test_naming_contexts_is_empty_when_storage_is_empty(): void
    {
        self::assertSame(
            [],
            (new InMemoryStorage())->rootDnList(),
        );
    }

    public function test_naming_contexts_returns_entries_whose_parent_is_missing(): void
    {
        $storage = EntryFixture::inMemoryStorage(
            new Entry(new Dn('dc=example,dc=com'), new Attribute('dc', 'example')),
            new Entry(new Dn('cn=Alice,dc=example,dc=com'), new Attribute('cn', 'Alice')),
            new Entry(new Dn('dc=other,dc=org'), new Attribute('dc', 'other')),
        );

        $contexts = array_map(
            fn(Dn $dn): string => $dn->toString(),
            $storage->rootDnList(),
        );

        sort($contexts);
        self::assertSame(
            ['dc=example,dc=com', 'dc=other,dc=org'],
            $contexts,
        );
    }

    public function test_naming_contexts_returns_orphans_whose_parent_is_not_in_storage(): void
    {
        $storage = EntryFixture::inMemoryStorage(
            new Entry(new Dn('cn=Alice,dc=example,dc=com'), new Attribute('cn', 'Alice')),
        );

        $contexts = array_map(
            fn(Dn $dn): string => $dn->toString(),
            $storage->rootDnList(),
        );

        self::assertSame(
            ['cn=alice,dc=example,dc=com'],
            $contexts,
        );
    }

    public function test_a_stored_entry_holds_no_pending_changes(): void
    {
        $storage = new InMemoryStorage();
        $entry = EntryFixture::withUuid(Entry::fromArray(
            'cn=alice,dc=example,dc=com',
            ['cn' => ['alice']],
        ));
        $entry->reset('cn');

        $storage->store($entry);

        self::assertSame(
            [],
            $storage->find(new Dn('cn=alice,dc=example,dc=com'))?->changes()->toArray(),
        );
    }

    public function test_mutating_an_entry_after_store_does_not_alter_stored_entry(): void
    {
        $entry = EntryFixture::withUuid(Entry::fromArray(
            'cn=bob,dc=example,dc=com',
            ['cn' => ['bob']],
        ));
        $this->subject->store($entry);
        $entry->get('cn')?->add('mutated');

        self::assertSame(
            ['bob'],
            $this->subject->find(new Dn('cn=bob,dc=example,dc=com'))?->get('cn')?->getValues(),
        );
    }

    public function test_multiple_backlinks_reversing_aliases_of_the_same_forward_attribute_both_resolve(): void
    {
        $schema = SchemaResource::Core->load()
            ->addAttributeType(new AttributeType(
                '1.500.10',
                ['teamMember', 'teamMemberAlias'],
                equalityOid: 'distinguishedNameMatch',
                extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
            ))
            ->addAttributeType(new AttributeType(
                '1.500.11',
                ['memberOfPrimary'],
                equalityOid: 'distinguishedNameMatch',
                noUserModification: true,
                extensions: [AttributeType::EXTENSION_LINKED_BY => ['teamMember']],
            ))
            ->addAttributeType(new AttributeType(
                '1.500.12',
                ['memberOfAlias'],
                equalityOid: 'distinguishedNameMatch',
                noUserModification: true,
                extensions: [AttributeType::EXTENSION_LINKED_BY => ['teamMemberAlias']],
            ));
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes($schema),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=team,dc=ex,dc=com',
            ['cn' => ['team'], 'teamMember' => ['cn=alice,dc=ex,dc=com']],
        )));

        self::assertSame(
            [
                ['cn=team,dc=ex,dc=com'],
                ['cn=team,dc=ex,dc=com'],
            ],
            [
                $subject->linkValues(
                    new Dn('cn=alice,dc=ex,dc=com'),
                    'memberOfPrimary',
                ),
                $subject->linkValues(
                    new Dn('cn=alice,dc=ex,dc=com'),
                    'memberOfAlias',
                ),
            ],
        );
    }

    public function test_delta_targeting_a_forward_attribute_alias_updates_existing_values_and_backlinks(): void
    {
        $schema = SchemaResource::Core->load()
            ->addAttributeType(new AttributeType(
                '1.500.20',
                ['teamMember', 'teamMemberAlias'],
                equalityOid: 'distinguishedNameMatch',
                extensions: [AttributeType::EXTENSION_LINKED => [AttributeType::EXTENSION_ENABLED_VALUE]],
            ))
            ->addAttributeType(new AttributeType(
                '1.500.21',
                ['teamMemberOf'],
                equalityOid: 'distinguishedNameMatch',
                noUserModification: true,
                extensions: [AttributeType::EXTENSION_LINKED_BY => ['teamMember']],
            ));
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes($schema),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=team,dc=ex,dc=com',
            ['cn' => ['team'], 'teamMember' => ['cn=alice,dc=ex,dc=com']],
        )));

        $subject->store(
            EntryFixture::withUuid(Entry::fromArray(
                'cn=team,dc=ex,dc=com',
                ['cn' => ['team']],
            )),
            links: new LinkDelta(added: ['teamMemberAlias' => ['cn=bob,dc=ex,dc=com']]),
        );

        self::assertSame(
            [
                ['cn=alice,dc=ex,dc=com', 'cn=bob,dc=ex,dc=com'],
                ['cn=team,dc=ex,dc=com'],
                ['cn=team,dc=ex,dc=com'],
            ],
            [
                array_values($subject->find(new Dn('cn=team,dc=ex,dc=com'))?->get('teamMember')?->getValues() ?? []),
                $subject->linkValues(
                    new Dn('cn=alice,dc=ex,dc=com'),
                    'teamMemberOf',
                ),
                $subject->linkValues(
                    new Dn('cn=bob,dc=ex,dc=com'),
                    'teamMemberOf',
                ),
            ],
        );
    }

    public function test_delta_updating_one_linked_attribute_preserves_other_linked_attributes(): void
    {
        $schema = SchemaResource::Core->load()->addAttributeType(new AttributeType(
            '1.500.30',
            ['ownedBy'],
            equalityOid: 'distinguishedNameMatch',
            noUserModification: true,
            extensions: [AttributeType::EXTENSION_LINKED_BY => ['owner']],
        ));
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes($schema),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            [
                'cn' => ['admins'],
                'member' => ['cn=alice,dc=ex,dc=com'],
                'owner' => ['cn=boss,dc=ex,dc=com'],
            ],
        )));

        $subject->store(
            EntryFixture::withUuid(Entry::fromArray(
                'cn=admins,dc=ex,dc=com',
                ['cn' => ['admins']],
            )),
            links: new LinkDelta(added: ['member' => ['cn=bob,dc=ex,dc=com']]),
        );

        $stored = $subject->find(new Dn('cn=admins,dc=ex,dc=com'));

        self::assertSame(
            [
                ['cn=alice,dc=ex,dc=com', 'cn=bob,dc=ex,dc=com'],
                ['cn=boss,dc=ex,dc=com'],
                ['cn=admins,dc=ex,dc=com'],
            ],
            [
                array_values($stored?->get('member')?->getValues() ?? []),
                array_values($stored?->get('owner')?->getValues() ?? []),
                $subject->linkValues(
                    new Dn('cn=boss,dc=ex,dc=com'),
                    'ownedBy',
                ),
            ],
        );
    }

    public function test_delta_add_and_remove_updates_backlinks_and_any_link_value(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            ['cn' => ['admins'], 'member' => ['cn=alice,dc=ex,dc=com']],
        )));

        $subject->store(
            EntryFixture::withUuid(Entry::fromArray(
                'cn=admins,dc=ex,dc=com',
                ['cn' => ['admins']],
            )),
            links: new LinkDelta(
                added: ['member' => ['cn=bob,dc=ex,dc=com']],
                removed: ['member' => ['cn=alice,dc=ex,dc=com']],
            ),
        );

        self::assertSame(
            [
                null,
                ['cn=admins,dc=ex,dc=com'],
                'cn=admins,dc=ex,dc=com',
            ],
            [
                $subject->anyLinkValue(
                    new Dn('cn=alice,dc=ex,dc=com'),
                    'memberOf',
                ),
                $subject->linkValues(
                    new Dn('cn=bob,dc=ex,dc=com'),
                    'memberOf',
                ),
                $subject->anyLinkValue(
                    new Dn('cn=bob,dc=ex,dc=com'),
                    'memberOf',
                ),
            ],
        );
    }

    public function test_atomic_rollback_restores_backlinks_after_delta_update(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            ['cn' => ['admins'], 'member' => ['cn=alice,dc=ex,dc=com']],
        )));

        try {
            $subject->atomic(function () use ($subject): void {
                $subject->store(
                    EntryFixture::withUuid(Entry::fromArray(
                        'cn=admins,dc=ex,dc=com',
                        ['cn' => ['admins']],
                    )),
                    links: new LinkDelta(
                        added: ['member' => ['cn=bob,dc=ex,dc=com']],
                        removed: ['member' => ['cn=alice,dc=ex,dc=com']],
                    ),
                );

                throw new RuntimeException('rollback');
            });
        } catch (RuntimeException) {
        }

        self::assertSame(
            [
                ['cn=admins,dc=ex,dc=com'],
                [],
            ],
            [
                $subject->linkValues(
                    new Dn('cn=alice,dc=ex,dc=com'),
                    'memberOf',
                ),
                $subject->linkValues(
                    new Dn('cn=bob,dc=ex,dc=com'),
                    'memberOf',
                ),
            ],
        );
    }

    public function test_a_group_below_a_renamed_subtree_is_read_as_a_backlink_under_its_new_dn(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=alice,dc=ex,dc=com',
            ['cn' => ['alice']],
        )));
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'ou=groups,dc=ex,dc=com',
            ['ou' => ['groups']],
        )));
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,ou=groups,dc=ex,dc=com',
            ['cn' => ['admins'], 'member' => ['cn=alice,dc=ex,dc=com']],
        )));

        $subject->renameSubtree(
            new Dn('ou=groups,dc=ex,dc=com'),
            new Dn('ou=teams,dc=ex,dc=com'),
        );

        $projected = $subject->find(
            new Dn('cn=alice,dc=ex,dc=com'),
            new EntryProjection(backlinks: ['memberof']),
        );

        self::assertSame(
            [
                ['cn=admins,ou=teams,dc=ex,dc=com'],
                ['cn=admins,ou=teams,dc=ex,dc=com'],
            ],
            [
                $subject->linkValues(
                    new Dn('cn=alice,dc=ex,dc=com'),
                    'memberOf',
                ),
                array_values($projected?->get('memberOf')?->getValues() ?? []),
            ],
        );
    }

    public function test_option_bearing_forward_link_is_not_indexed_as_a_backlink(): void
    {
        $subject = new InMemoryStorage(
            linkedAttributes: new LinkedAttributes(SchemaResource::Core->load()),
        );
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            ['cn' => ['admins'], 'member;lang-en' => ['cn=alice,dc=ex,dc=com']],
        )));

        self::assertSame(
            [],
            $subject->linkValues(
                new Dn('cn=alice,dc=ex,dc=com'),
                'memberOf',
            ),
        );
    }

    public function test_list_with_backlink_narrowing_respects_one_level_scope(): void
    {
        $subject = $this->fromContainer(InMemoryStorage::class);
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'dc=ex,dc=com',
            ['dc' => ['ex']],
        )));
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'ou=sub,dc=ex,dc=com',
            ['ou' => ['sub']],
        )));
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=alice,dc=ex,dc=com',
            ['cn' => ['alice']],
        )));
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=bob,ou=sub,dc=ex,dc=com',
            ['cn' => ['bob']],
        )));
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            [
                'cn' => ['admins'],
                'member' => [
                    'cn=bob,ou=sub,dc=ex,dc=com',
                    'cn=alice,dc=ex,dc=com',
                ],
            ],
        )));

        $entries = iterator_to_array($subject->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn('dc=ex,dc=com'),
                subtree: false,
            ),
            filter: Filters::equal(
                'memberOf',
                'cn=admins,dc=ex,dc=com',
            ),
        ))->entries());

        self::assertSame(
            ['cn=alice,dc=ex,dc=com'],
            array_map(
                static fn(Entry $entry): string => $entry->getDn()->toString(),
                $entries,
            ),
        );
    }

    public function test_list_with_backlink_narrowing_pages_in_ascending_key_order(): void
    {
        $subject = $this->fromContainer(InMemoryStorage::class);
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=alice,dc=ex,dc=com',
            ['cn' => ['alice']],
        )));
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=bob,dc=ex,dc=com',
            ['cn' => ['bob']],
        )));
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=carol,dc=ex,dc=com',
            ['cn' => ['carol']],
        )));
        $subject->store(EntryFixture::withUuid(Entry::fromArray(
            'cn=admins,dc=ex,dc=com',
            [
                'cn' => ['admins'],
                'member' => [
                    'cn=carol,dc=ex,dc=com',
                    'cn=alice,dc=ex,dc=com',
                    'cn=bob,dc=ex,dc=com',
                ],
            ],
        )));

        $filter = Filters::equal(
            'memberOf',
            'cn=admins,dc=ex,dc=com',
        );
        $firstStream = $subject->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(''),
                subtree: true,
            ),
            filter: $filter,
            bounds: new ReadBounds(slice: new PageSlice(2)),
        ))->entries();
        $firstDns = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            iterator_to_array($firstStream),
        );
        $secondStream = $subject->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(''),
                subtree: true,
            ),
            filter: $filter,
            bounds: new ReadBounds(
                slice: new PageSlice(
                    2,
                    $firstStream->getReturn()?->cursor,
                ),
            ),
        ))->entries();
        $secondDns = array_map(
            static fn(Entry $entry): string => $entry->getDn()->toString(),
            iterator_to_array($secondStream),
        );

        self::assertSame(
            [
                ['cn=alice,dc=ex,dc=com', 'cn=bob,dc=ex,dc=com'],
                ['cn=carol,dc=ex,dc=com'],
                false,
            ],
            [
                $firstDns,
                $secondDns,
                $secondStream->getReturn()?->hasMore,
            ],
        );
    }

    protected function makeStorageContainer(Entry ...$entries): Container
    {
        return $this->containerFor(EntryFixture::inMemoryStorage(...$entries));
    }

    protected function uidLinkStorage(): StorageConfigInterface
    {
        return new InMemoryStorageConfig();
    }
}
