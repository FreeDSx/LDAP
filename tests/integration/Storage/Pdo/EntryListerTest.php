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
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\PdoListQueryBuilder;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SortedListReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SortKeyComparator;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\EntryLinkFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\RecordingPdo;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class EntryListerTest extends TestCase
{
    use EntryLinkFixtureTrait;

    private const BASE = 'dc=example,dc=com';

    /**
     * Each typedown fixture entry by DN, with its cn, its sn values and its uidNumber values.
     *
     * @var array<string, array{string, list<string>, list<string>}>
     */
    private const TYPEDOWN_ENTRIES = [
        'cn=Alice,dc=example,dc=com' => [
            'Alice',
            ['Smith'],
            ['10'],
        ],
        'cn=bob,dc=example,dc=com' => [
            'bob',
            ['smith'],
            ['-3'],
        ],
        'cn=Carol,dc=example,dc=com' => [
            'Carol',
            [
                'Zed',
                'Adams',
            ],
            [
                '200',
                '7',
            ],
        ],
        'cn=dave,dc=example,dc=com' => [
            'dave',
            [],
            [],
        ],
        'cn=Eve,dc=example,dc=com' => [
            'Eve',
            ['van  Helsing'],
            ['0'],
        ],
        'cn=frank,dc=example,dc=com' => [
            'frank',
            ['Brown'],
            ['1000'],
        ],
        'cn=Gina,dc=example,dc=com' => [
            'Gina',
            ['Brownstone'],
            ['10'],
        ],
        'cn=Hank,ou=people,dc=example,dc=com' => [
            'Hank',
            ['Abbott'],
            ['5'],
        ],
        'cn=Ivy,dc=other' => [
            'Ivy',
            ['Aaron'],
            ['1'],
        ],
    ];

    private RecordingPdo $pdo;

    private EntryLister $subject;

    private EntryWriter $storage;

    private SortKeyComparator $comparator;

    protected function setUp(): void
    {
        $this->pdo = new RecordingPdo('sqlite::memory:');
        (new PdoSchema(new SqliteDialect()))->apply($this->pdo);

        $container = $this->container();
        $this->subject = $container->get(EntryLister::class);
        $this->storage = $container->get(EntryWriter::class);
        $this->comparator = $container->get(SortKeyComparator::class);

        $this->store(
            self::BASE,
            new Attribute('dc', 'example'),
        );
    }

    /**
     * Canonicalizing drops the space in "cn=spaced, dc=..." where LOWER() keeps it, so keying the sort off the
     * lowercased DN rather than lc_dn misses this entry's sidecar rows and sorts it as if the attribute were unset.
     */
    public function test_sorting_keys_off_a_dn_whose_canonical_form_differs_from_its_literal_case(): void
    {
        $this->store(
            'cn=spaced, dc=example,dc=com',
            new Attribute('sn', 'aaa'),
        );
        $this->store(
            'cn=plain,dc=example,dc=com',
            new Attribute('sn', 'bbb'),
        );

        self::assertSame(
            ['cn=spaced, dc=example,dc=com', 'cn=plain,dc=example,dc=com'],
            $this->dns(new StorageListOptions(
                scope: $this->subtreeScope(),
                filter: Filters::present('sn'),
                sortKeys: [new SortKey('sn')],
            )),
        );
    }

    public function test_first_child_reads_one_entry_when_several_are_below_the_base(): void
    {
        $this->store('cn=Alice,dc=example,dc=com');
        $this->store('cn=Bob,dc=example,dc=com');
        $this->store('cn=Carol,dc=example,dc=com');

        self::assertSame(
            ['cn=Alice,dc=example,dc=com'],
            $this->dns(StorageListOptions::firstChild(new Dn(self::BASE))),
        );
    }

    public function test_lists_differing_only_in_size_limit_share_one_prepared_statement(): void
    {
        foreach (range(1, 3) as $i) {
            $this->store(
                "cn=e{$i},dc=example,dc=com",
                new Attribute('sn', 'x'),
            );
        }

        foreach ([1, 2, 3] as $lookthroughLimit) {
            $this->dns(new StorageListOptions(
                scope: $this->subtreeScope(),
                filter: Filters::equal('sn', 'x'),
                bounds: new ReadBounds(lookthroughLimit: $lookthroughLimit),
            ));
        }

        self::assertCount(
            1,
            array_filter(
                $this->pdo->preparedMatching('LIMIT ?'),
                static fn(string $query): bool => !str_contains($query, 'entry_attribute_links'),
            ),
        );
    }

    public function test_a_projection_that_materializes_nothing_still_yields_the_dns(): void
    {
        $this->store(
            'cn=bob,dc=example,dc=com',
            new Attribute('sn', 'x'),
        );

        $entries = iterator_to_array($this->subject->list(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::equal('sn', 'x'),
            projection: new EntryProjection([]),
        ))->entries());

        self::assertCount(
            1,
            $entries,
        );
        self::assertSame(
            'cn=bob,dc=example,dc=com',
            $entries[0]->getDn()->toString(),
        );
        self::assertSame(
            [],
            $entries[0]->toArray(),
        );
    }

    public function test_a_composed_filter_search_from_the_root_skips_an_excluded_reserved_context(): void
    {
        $this->store(
            'cn=config',
            new Attribute('cn', 'config'),
            new Attribute('objectClass', 'top'),
        );
        $this->store(
            'cn=server,cn=config',
            new Attribute('cn', 'server'),
            new Attribute('objectClass', 'top'),
        );
        $this->store(
            'cn=server,dc=example,dc=com',
            new Attribute('cn', 'server'),
            new Attribute('objectClass', 'top'),
        );

        // Two equalities drive the composed-streaming path, which must still honor the reserved-context exclusion.
        $dns = $this->dns(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(''),
                subtree: true,
                excludedSuffixes: [new Dn('cn=config')],
            ),
            filter: Filters::and(
                Filters::equal('objectClass', 'top'),
                Filters::equal('cn', 'server'),
            ),
        ));

        self::assertContains(
            'cn=server,dc=example,dc=com',
            $dns,
        );
        self::assertNotContains(
            'cn=server,cn=config',
            $dns,
        );
    }

    public function test_listing_from_the_root_returns_every_entry(): void
    {
        $this->store('cn=Alice,dc=example,dc=com');

        self::assertCount(
            2,
            $this->dns(StorageListOptions::matchAll(
                new Dn(''),
                true,
            )),
        );
    }

    #[DataProvider('countedLists')]
    public function test_a_count_is_what_the_list_yields(
        FilterInterface $filter,
        bool $subtree,
        int $expected,
    ): void {
        $this->store(
            'cn=Alice,dc=example,dc=com',
            new Attribute(
                'cn',
                'Alice',
            ),
            new Attribute(
                'sn',
                'Smith',
            ),
        );
        $this->store(
            'cn=Bob,dc=example,dc=com',
            new Attribute(
                'cn',
                'Bob',
            ),
        );
        $options = $this->matching(
            $filter,
            $subtree,
        );

        self::assertSame(
            [$expected, $expected],
            [
                count($this->dns($options)),
                $this->subject->countListed($options),
            ],
        );
    }

    /**
     * @return iterable<string, array{FilterInterface, bool, int}>
     */
    public static function countedLists(): iterable
    {
        yield 'a subtree' => [
            Filters::present('cn'),
            true,
            2,
        ];
        yield 'one level' => [
            Filters::present('cn'),
            false,
            2,
        ];
        yield 'a value' => [
            Filters::equal(
                'sn',
                'Smith',
            ),
            true,
            1,
        ];
    }

    public function test_a_count_stops_one_past_the_lookthrough_limit(): void
    {
        foreach (['Alice', 'Bob', 'Carol'] as $name) {
            $this->store(
                sprintf(
                    'cn=%s,dc=example,dc=com',
                    $name,
                ),
                new Attribute(
                    'cn',
                    $name,
                ),
            );
        }

        self::assertSame(
            2,
            $this->subject->countListed(new StorageListOptions(
                scope: $this->subtreeScope(),
                filter: Filters::present('cn'),
                bounds: new ReadBounds(lookthroughLimit: 1),
            )),
        );
    }

    public function test_a_filter_storage_cannot_decide_alone_is_not_counted(): void
    {
        self::assertNull($this->subject->countListed($this->matching(Filters::equal(
            'bogusAttr',
            'x',
        ))));
    }

    #[DataProvider('typedowns')]
    public function test_the_entries_counted_ahead_of_a_typedown_are_those_the_walk_passes_first(
        SortKey $sortKey,
        string $assertion,
    ): void {
        $this->storeTypedownList();
        $options = new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::present('cn'),
            sortKeys: [$sortKey],
        );

        self::assertSame(
            $this->walkedAhead(
                $options,
                $sortKey,
                $assertion,
            ),
            $this->subject->countAhead(
                $options,
                $assertion,
            ),
        );
    }

    /**
     * @return iterable<string, array{SortKey, string}>
     */
    public static function typedowns(): iterable
    {
        $assertions = [
            'cn' => [
                'b',
                'Carol',
                'e',
                'z',
            ],
            'sn' => [
                'a',
                'adams',
                'Brown',
                'browns',
                'SMITH',
                '  Smith',
                'sm',
                'van helsing',
                "van \t Helsing",
                'zz',
            ],
            'uidNumber' => [
                '-5',
                '-3',
                '0',
                '7',
                '8',
                '1000',
                '5000',
            ],
        ];

        foreach ($assertions as $attribute => $values) {
            foreach ($values as $value) {
                yield "{$attribute} ascending to {$value}" => [
                    SortKey::ascending($attribute),
                    $value,
                ];
                yield "{$attribute} descending to {$value}" => [
                    SortKey::descending($attribute),
                    $value,
                ];
            }
        }
        yield 'uidNumber naming its integer rule' => [
            SortKey::ascending(
                'uidNumber',
                'integerOrderingMatch',
            ),
            '8',
        ];
        yield 'uidNumber naming its integer equality rule' => [
            SortKey::descending(
                'uidNumber',
                'integerMatch',
            ),
            '8',
        ];
    }

    #[DataProvider('typedownScopes')]
    public function test_the_entries_counted_ahead_of_a_typedown_are_those_the_walk_passes_first_in_every_scope(
        ListScope $scope,
        SortKey $sortKey,
    ): void {
        $this->storeTypedownList();
        $this->store(
            'cn=policy,dc=example,dc=com',
            new Attribute(
                'objectClass',
                'top',
                'subentry',
            ),
            new Attribute(
                'cn',
                'policy',
            ),
            new Attribute(
                'sn',
                'Carter',
            ),
        );
        $options = new StorageListOptions(
            scope: $scope,
            filter: Filters::present('cn'),
            sortKeys: [$sortKey],
        );

        self::assertSame(
            $this->walkedAhead(
                $options,
                $sortKey,
                'c',
            ),
            $this->subject->countAhead(
                $options,
                'c',
            ),
        );
    }

    /**
     * @return iterable<string, array{ListScope, SortKey}>
     */
    public static function typedownScopes(): iterable
    {
        $base = new Dn(self::BASE);

        yield 'one level' => [
            new ListScope(
                $base,
                false,
            ),
            SortKey::ascending('sn'),
        ];
        yield 'from the root' => [
            new ListScope(
                new Dn(''),
                true,
            ),
            SortKey::descending('sn'),
        ];
        yield 'subentries hidden' => [
            new ListScope(
                $base,
                true,
                SubentryVisibility::Hide,
            ),
            SortKey::ascending('sn'),
        ];
        yield 'subentries only' => [
            new ListScope(
                $base,
                true,
                SubentryVisibility::Only,
            ),
            SortKey::descending('sn'),
        ];
    }

    public function test_the_entries_counted_ahead_of_a_typedown_follow_the_primary_of_several_sort_keys(): void
    {
        $this->storeTypedownList();
        $primary = SortKey::descending('uidNumber');
        $options = new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::present('cn'),
            sortKeys: [
                $primary,
                SortKey::ascending('sn'),
            ],
        );

        self::assertSame(
            $this->walkedAhead(
                $options,
                $primary,
                '8',
            ),
            $this->subject->countAhead(
                $options,
                '8',
            ),
        );
    }

    public function test_a_sort_naming_the_integer_equality_rule_orders_values_as_integers(): void
    {
        $this->storeTypedownList();

        self::assertSame(
            [
                'cn=bob,dc=example,dc=com',
                'cn=Eve,dc=example,dc=com',
                'cn=Hank,ou=people,dc=example,dc=com',
                'cn=Carol,dc=example,dc=com',
                'cn=Alice,dc=example,dc=com',
                'cn=Gina,dc=example,dc=com',
                'cn=frank,dc=example,dc=com',
                'cn=dave,dc=example,dc=com',
            ],
            $this->dns(new StorageListOptions(
                scope: $this->subtreeScope(),
                filter: Filters::present('cn'),
                sortKeys: [SortKey::ascending(
                    'uidNumber',
                    'integerMatch',
                )],
            )),
        );
    }

    public function test_a_sorted_list_sorts_ten_thousand_keys_at_a_time_and_reads_its_entries_by_key(): void
    {
        $this->storeNumbered(10_001);

        $dns = $this->dns($this->sortedByCn());

        self::assertSame(
            [
                10_001,
                self::numbered(0),
                self::numbered(10_000),
                2,
                21,
            ],
            [
                count($dns),
                $dns[0],
                $dns[10_000],
                count($this->pdo->runsMatching('LIMIT ? OFFSET ?')),
                count($this->pdo->runsMatching('WHERE entry_id IN (')),
            ],
        );
    }

    public function test_a_sorted_paged_walk_sorts_once_for_each_window_it_reads_through(): void
    {
        $this->storeNumbered(10);

        $pages = $this->sortedPages(
            $this->listerSortingWindowsOf(4),
            3,
        );

        self::assertSame(
            array_chunk(
                self::numberedRange(
                    0,
                    9,
                ),
                3,
            ),
            $pages,
        );
        self::assertCount(
            3,
            $this->pdo->runsMatching('LIMIT ? OFFSET ?'),
        );
    }

    public function test_pages_resuming_deep_inside_one_window_hand_over_each_entry_once(): void
    {
        $this->storeNumbered(12);

        $pages = $this->sortedPages(
            $this->listerSortingWindowsOf(8),
            2,
        );

        self::assertSame(
            array_chunk(
                self::numberedRange(
                    0,
                    11,
                ),
                2,
            ),
            $pages,
        );
        self::assertCount(
            3,
            $this->pdo->runsMatching('LIMIT ? OFFSET ?'),
        );
    }

    public function test_pages_ending_on_a_window_edge_sort_each_window_once(): void
    {
        $this->storeNumbered(12);

        $pages = $this->sortedPages(
            $this->listerSortingWindowsOf(4),
            2,
        );

        self::assertSame(
            array_chunk(
                self::numberedRange(
                    0,
                    11,
                ),
                2,
            ),
            $pages,
        );
        self::assertCount(
            4,
            $this->pdo->runsMatching('LIMIT ? OFFSET ?'),
        );
    }

    public function test_a_page_resumed_within_a_window_reads_no_more_entries_than_it_can_hand_over(): void
    {
        $this->storeNumbered(30);
        $lister = $this->listerSortingWindowsOf(20);
        [, $afterFirst] = $this->sortedPage(
            $lister,
            2,
            null,
        );
        [, $afterSecond] = $this->sortedPage(
            $lister,
            2,
            $afterFirst,
        );
        $readsBefore = count($this->pdo->runsMatching('WHERE entry_id IN ('));

        $this->sortedPage(
            $lister,
            2,
            $afterSecond,
        );

        self::assertSame(
            [8],
            array_map(
                self::keysRead(...),
                array_slice(
                    $this->pdo->runsMatching('WHERE entry_id IN ('),
                    $readsBefore,
                ),
            ),
        );
    }

    public function test_an_entry_deleted_after_it_was_handed_over_shifts_no_later_page(): void
    {
        $this->storeNumbered(10);
        $lister = $this->listerSortingWindowsOf(10);
        [, $afterFirst] = $this->sortedPage(
            $lister,
            3,
            null,
        );
        [, $afterSecond] = $this->sortedPage(
            $lister,
            3,
            $afterFirst,
        );
        $this->storage->remove(new Dn(self::numbered(4)));

        [$third] = $this->sortedPage(
            $lister,
            3,
            $afterSecond,
        );

        self::assertSame(
            self::numberedRange(
                6,
                8,
            ),
            $third,
        );
    }

    public function test_a_run_of_entries_deleted_between_pages_does_not_end_the_walk(): void
    {
        $this->storeNumbered(12);
        $lister = $this->listerSortingWindowsOf(4);
        [, $afterFirst] = $this->sortedPage(
            $lister,
            2,
            null,
        );
        [, $afterSecond] = $this->sortedPage(
            $lister,
            2,
            $afterFirst,
        );
        $deleted = self::numberedRange(
            4,
            9,
        );
        foreach ($deleted as $dn) {
            $this->storage->remove(new Dn($dn));
        }

        [$third, , $hasMore] = $this->sortedPage(
            $lister,
            2,
            $afterSecond,
        );

        self::assertSame(
            [
                self::numberedRange(
                    10,
                    11,
                ),
                false,
            ],
            [
                $third,
                $hasMore,
            ],
        );
    }

    public function test_a_sorted_list_reads_whether_each_entry_has_children_along_with_it(): void
    {
        $this->store(
            'ou=people,dc=example,dc=com',
            new Attribute(
                'sn',
                'x',
            ),
        );
        $this->store(
            'cn=Alice,ou=people,dc=example,dc=com',
            new Attribute(
                'sn',
                'x',
            ),
        );
        $flags = [];

        $entries = $this->subject->list(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::equal(
                'sn',
                'x',
            ),
            projection: new EntryProjection(withHasSubordinates: true),
            sortKeys: [new SortKey('sn')],
        ))->entries();
        foreach ($entries as $entry) {
            $flags[$entry->getDn()->toString()] = $entry->get('hasSubordinates')?->firstValue();
        }

        self::assertSame(
            [
                'ou=people,dc=example,dc=com' => 'TRUE',
                'cn=Alice,ou=people,dc=example,dc=com' => 'FALSE',
            ],
            $flags,
        );
    }

    #[DataProvider('typedownsSqlCannotPlace')]
    public function test_a_typedown_sql_could_order_other_than_its_rule_is_not_counted_ahead(
        FilterInterface $filter,
        ?SortKey $sortKey,
        string $assertion,
    ): void {
        $this->storeTypedownList();

        self::assertNull($this->subject->countAhead(
            new StorageListOptions(
                scope: $this->subtreeScope(),
                filter: $filter,
                sortKeys: $sortKey === null
                    ? []
                    : [$sortKey],
            ),
            $assertion,
        ));
    }

    /**
     * @return iterable<string, array{FilterInterface, ?SortKey, string}>
     */
    public static function typedownsSqlCannotPlace(): iterable
    {
        $cn = Filters::present('cn');

        yield 'an unsorted list' => [
            $cn,
            null,
            'smith',
        ];
        yield 'a filter storage cannot decide alone' => [
            Filters::equal(
                'bogusAttr',
                'x',
            ),
            SortKey::ascending('sn'),
            'smith',
        ];
        yield 'a non-ASCII assertion' => [
            $cn,
            SortKey::ascending('sn'),
            'é',
        ];
        yield 'a digit-only assertion ordered lexically' => [
            $cn,
            SortKey::ascending('sn'),
            '123',
        ];
        yield 'a non-integer ordered as integers' => [
            $cn,
            SortKey::ascending('uidNumber'),
            '7a',
        ];
        yield 'an integer past the cast' => [
            $cn,
            SortKey::ascending('uidNumber'),
            '99999999999999999999',
        ];
        yield 'an ordering rule other than the attribute\'s own' => [
            $cn,
            SortKey::ascending(
                'sn',
                'caseExactOrderingMatch',
            ),
            'smith',
        ];
        yield 'an attribute with no ordering rule' => [
            $cn,
            SortKey::ascending('description'),
            'x',
        ];
        yield 'an attribute option' => [
            $cn,
            SortKey::ascending('sn;lang-en'),
            'smith',
        ];
        yield 'a descending key a padded comparison of the stored column misreads' => [
            $cn,
            SortKey::descending('sn'),
            str_repeat(
                'a',
                254,
            ),
        ];
    }

    public function test_interleaved_lists_do_not_share_cursor_state(): void
    {
        $this->store('cn=Alice,dc=example,dc=com');
        $this->store('cn=Bob,dc=example,dc=com');
        $this->store('cn=Carol,dc=example,dc=com');
        $options = StorageListOptions::matchAll(
            new Dn(self::BASE),
            true,
        );

        $outer = $this->subject->list($options)->entries();
        $outer->current();
        $outer->next();

        $inner = iterator_to_array($this->subject->list($options)->entries());

        $remaining = [];
        while ($outer->valid()) {
            $remaining[] = $outer->current();
            $outer->next();
        }

        self::assertCount(
            4,
            $inner,
        );
        // The outer list yielded one entry before the inner one ran, so the other three must still come through.
        self::assertCount(
            3,
            $remaining,
        );
    }

    /**
     * The trigram predicate only narrows, so excluding a true match cannot be undone by the caller's re-check.
     */
    public function test_a_substring_match_past_the_indexed_window_is_still_a_candidate(): void
    {
        [$subject, $storage] = $this->indexed(SubstringIndexMode::Trigram);
        $storage->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=late,dc=example,dc=com'),
            new Attribute('cn', 'late'),
            new Attribute('sn', str_repeat('x', 300) . 'needle'),
        )));

        self::assertSame(
            ['cn=late,dc=example,dc=com'],
            $this->dnsFrom(
                $subject,
                Filters::contains('sn', 'needle'),
            ),
        );
    }

    public function test_a_substring_inside_the_indexed_window_still_narrows(): void
    {
        [$subject, $storage] = $this->indexed(SubstringIndexMode::Trigram);
        $storage->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=hit,dc=example,dc=com'),
            new Attribute('cn', 'hit'),
            new Attribute('sn', 'haystack-needle'),
        )));
        $storage->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=miss,dc=example,dc=com'),
            new Attribute('cn', 'miss'),
            new Attribute('sn', 'nothing-here'),
        )));

        self::assertSame(
            ['cn=hit,dc=example,dc=com'],
            $this->dnsFrom(
                $subject,
                Filters::contains('sn', 'needle'),
            ),
        );
    }

    #[DataProvider('preparedSubstringProvider')]
    public function test_a_substring_index_admits_a_value_its_rule_prepares_to_hold_the_fragment(
        SubstringIndexMode $mode,
        string $value,
        string $fragment,
    ): void {
        if ($mode === SubstringIndexMode::Auto && !Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build has no FTS5 trigram tokenizer.');
        }
        [$subject, $storage] = $this->indexed($mode);
        $storage->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=prepared,dc=example,dc=com'),
            new Attribute(
                'cn',
                'prepared',
            ),
            new Attribute(
                'sn',
                $value,
            ),
        )));

        self::assertSame(
            ['cn=prepared,dc=example,dc=com'],
            $this->dnsFrom(
                $subject,
                Filters::contains(
                    'sn',
                    $fragment,
                ),
            ),
        );
    }

    /**
     * @return Generator<string, array{SubstringIndexMode, string, string}>
     */
    public static function preparedSubstringProvider(): Generator
    {
        $cases = [
            'a sharp s asked for spelled out' => [
                'Straße',
                'strasse',
            ],
            'a spelled-out form asked for with a sharp s' => [
                'Strasse',
                'traße',
            ],
            'a ligature' => [
                "Con\u{FB01}dential",
                'onfid',
            ],
            'fullwidth letters' => [
                "\u{FF33}\u{FF2D}\u{FF29}\u{FF34}\u{FF28}",
                'mit',
            ],
            'a soft hyphen' => [
                "Ever\u{00AD}green",
                'ergre',
            ],
            'a no-break space' => [
                "New\u{00A0}York",
                'w y',
            ],
            'repeated spaces' => [
                'Mary   Ann',
                'ry an',
            ],
        ];

        foreach ([SubstringIndexMode::Trigram, SubstringIndexMode::Auto] as $mode) {
            foreach ($cases as $name => [$value, $fragment]) {
                yield "{$mode->name} index, {$name}" => [
                    $mode,
                    $value,
                    $fragment,
                ];
            }
        }
    }

    public function test_a_listed_entry_carries_its_linked_values(): void
    {
        $this->store(
            'cn=Bob,dc=example,dc=com',
            new Attribute('cn', 'Bob'),
        );
        $this->store(
            'cn=Admins,dc=example,dc=com',
            new Attribute('cn', 'Admins'),
        );
        $this->linkTogether(
            $this->pdo,
            'cn=admins,dc=example,dc=com',
            'cn=bob,dc=example,dc=com',
        );

        $admins = null;
        foreach ($this->subject->list($this->allWithCn())->entries() as $entry) {
            if ($entry->getDn()->toString() === 'cn=Admins,dc=example,dc=com') {
                $admins = $entry;
            }
        }

        self::assertSame(
            ['cn=Bob,dc=example,dc=com'],
            $admins?->get('member')?->getValues(),
        );
    }

    public function test_a_listed_group_over_the_cap_is_bounded_while_a_smaller_one_stays_whole(): void
    {
        $this->groupOf('Big', 5);
        $this->groupOf('Small', 2);

        $members = $this->linkedValuesByDn(3);

        self::assertSame(
            ['member;range=0-2'],
            array_keys($members['cn=Big,dc=example,dc=com']),
        );
        self::assertCount(
            3,
            $members['cn=Big,dc=example,dc=com']['member;range=0-2'],
        );
        self::assertSame(
            ['member'],
            array_keys($members['cn=Small,dc=example,dc=com']),
        );
        self::assertCount(
            2,
            $members['cn=Small,dc=example,dc=com']['member'],
        );
    }

    public function test_links_totalling_more_than_the_cap_across_entries_are_each_returned_whole(): void
    {
        $this->groupOf('First', 2);
        $this->groupOf('Second', 2);

        $members = $this->linkedValuesByDn(3);

        self::assertCount(
            2,
            $members['cn=First,dc=example,dc=com']['member'] ?? [],
        );
        self::assertCount(
            2,
            $members['cn=Second,dc=example,dc=com']['member'] ?? [],
        );
    }

    public function test_a_list_materializing_nothing_asks_for_no_links(): void
    {
        $this->store(
            'cn=Admins,dc=example,dc=com',
            new Attribute('cn', 'Admins'),
        );
        $this->pdo->prepared = [];

        $this->dns($this->allWithCn(attributes: []));

        self::assertSame(
            [],
            $this->pdo->preparedMatching('entry_attribute_links'),
        );
    }

    public function test_a_projection_naming_no_linked_type_asks_for_no_links(): void
    {
        $this->store(
            'cn=Admins,dc=example,dc=com',
            new Attribute('cn', 'Admins'),
        );
        $this->pdo->prepared = [];

        $this->dns($this->allWithCn(attributes: ['cn']));

        self::assertSame(
            [],
            $this->pdo->preparedMatching('entry_attribute_links'),
        );
    }

    public function test_a_linked_attribute_matches_an_assertion_spelled_differently(): void
    {
        $this->groupOf('Admins', 1);

        self::assertSame(
            ['cn=Admins,dc=example,dc=com'],
            $this->dns($this->matching(Filters::equal('member', 'CN=Admins0, DC=Example, DC=Com'))),
        );
    }

    public function test_a_one_level_list_matches_a_linked_attribute(): void
    {
        $this->groupOf(
            'Admins',
            1,
        );

        self::assertSame(
            ['cn=Admins,dc=example,dc=com'],
            $this->dns($this->matching(
                Filters::equal(
                    'member',
                    'cn=Admins0,dc=example,dc=com',
                ),
                subtree: false,
            )),
        );
    }

    public function test_a_one_level_list_matches_a_backlink(): void
    {
        $this->groupOf(
            'Admins',
            1,
        );

        self::assertSame(
            ['cn=Admins0,dc=example,dc=com'],
            $this->dns($this->matching(
                Filters::equal(
                    'memberOf',
                    'cn=Admins,dc=example,dc=com',
                ),
                subtree: false,
            )),
        );
    }

    public function test_a_linked_attribute_matches_nothing_for_an_assertion_that_is_not_a_dn(): void
    {
        $this->groupOf('Admins', 1);

        self::assertSame(
            [],
            $this->dns($this->matching(Filters::equal('member', 'not a dn'))),
        );
    }

    public function test_a_linked_attribute_is_present_only_on_the_entries_holding_one(): void
    {
        $this->groupOf('Admins', 1);

        self::assertSame(
            ['cn=Admins,dc=example,dc=com'],
            $this->dns($this->matching(Filters::present('member'))),
        );
    }

    public function test_a_linked_value_dropped_from_an_entry_stops_matching(): void
    {
        $this->groupOf('Admins', 1);
        $this->store(
            'cn=Admins,dc=example,dc=com',
            new Attribute('cn', 'Admins'),
        );

        self::assertSame(
            [],
            $this->dns($this->matching(Filters::present('member'))),
        );
    }

    public function test_a_filter_without_an_sql_form_skips_an_entry_whose_parent_is_not_stored(): void
    {
        $this->store(
            'cn=Orphan,ou=Missing,dc=example,dc=com',
            new Attribute(
                'cn',
                'Orphan',
            ),
        );

        self::assertSame(
            [self::BASE],
            $this->dnsFrom(
                $this->subject,
                Filters::extensible(
                    'cn',
                    'Orphan',
                    'caseExactMatch',
                ),
            ),
        );
    }

    public function test_a_replica_lists_an_entry_whose_parent_is_not_stored_for_a_filter_without_an_sql_form(): void
    {
        $this->store(
            'cn=Orphan,ou=Missing,dc=example,dc=com',
            new Attribute(
                'cn',
                'Orphan',
            ),
        );

        self::assertSame(
            [
                self::BASE,
                'cn=Orphan,ou=Missing,dc=example,dc=com',
            ],
            $this->dnsFrom(
                $this->replicaLister(),
                Filters::extensible(
                    'cn',
                    'Orphan',
                    'caseExactMatch',
                ),
            ),
        );
    }

    /**
     * Entries holding several values, none, or values spelled unlike their stored form, below the base and beside it.
     */
    private function storeTypedownList(): void
    {
        $this->store(
            'ou=people,dc=example,dc=com',
            new Attribute(
                'ou',
                'people',
            ),
        );
        $this->store(
            'dc=other',
            new Attribute(
                'dc',
                'other',
            ),
        );

        foreach (self::TYPEDOWN_ENTRIES as $dn => [$cn, $surnames, $uidNumbers]) {
            $attributes = [new Attribute(
                'cn',
                $cn,
            )];
            if ($surnames !== []) {
                $attributes[] = new Attribute(
                    'sn',
                    ...$surnames,
                );
            }
            if ($uidNumbers !== []) {
                $attributes[] = new Attribute(
                    'uidNumber',
                    ...$uidNumbers,
                );
            }
            $this->store(
                $dn,
                ...$attributes,
            );
        }
    }

    private function storeNumbered(int $count): void
    {
        for ($i = 0; $i < $count; $i++) {
            $this->store(
                self::numbered($i),
                new Attribute(
                    'cn',
                    sprintf(
                        'e%05d',
                        $i,
                    ),
                ),
                new Attribute(
                    'sn',
                    'x',
                ),
            );
        }
    }

    private static function numbered(int $i): string
    {
        return sprintf(
            'cn=e%05d,dc=example,dc=com',
            $i,
        );
    }

    private function sortedByCn(): StorageListOptions
    {
        return new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::equal(
                'sn',
                'x',
            ),
            sortKeys: [new SortKey('cn')],
        );
    }

    /**
     * @param array<class-string, object> $instances
     */
    private function container(array $instances = []): Container
    {
        $options = TestServerOptions::sqlite();
        $options->getSchemaConfig()->setSources(
            SchemaResource::Core,
            SchemaResource::Nis,
        );

        return Container::forServer(
            $options,
            [
                PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo),
                ...$instances,
            ],
        );
    }

    private function listerSortingWindowsOf(int $keys): EntryLister
    {
        $container = $this->container();

        return $this->container([SortedListReader::class => new SortedListReader(
            $container->get(PdoConnection::class),
            $container->get(PdoListQueryBuilder::class),
            $keys,
        )])->get(EntryLister::class);
    }

    /**
     * One page of the sorted list, resumed as paging resumes it: keeping a window on every page after the first.
     *
     * @return array{list<string>, ?PageCursor, bool}
     */
    private function sortedPage(
        EntryLister $lister,
        int $size,
        ?PageCursor $after,
    ): array {
        $options = $this->sortedByCn();
        $fetched = $lister->list(new StorageListOptions(
            scope: $options->scope,
            filter: $options->filter,
            sortKeys: $options->sortKeys,
            bounds: new ReadBounds(slice: new PageSlice(
                $size,
                $after,
                null,
                $after !== null,
            )),
        ))->fetched();
        $dns = [];

        foreach ($fetched as $entry) {
            $dns[] = $entry->entry->getDn()->toString();
        }
        $batch = $fetched->getReturn();

        return [
            $dns,
            $batch?->cursor,
            $batch->hasMore ?? false,
        ];
    }

    /**
     * Every page of the sorted list, cut off well past what the fixtures need rather than hanging.
     *
     * @return list<list<string>>
     */
    private function sortedPages(
        EntryLister $lister,
        int $size,
    ): array {
        $pages = [];
        $after = null;

        for ($i = 0; $i < 20; $i++) {
            [$dns, $after, $hasMore] = $this->sortedPage(
                $lister,
                $size,
                $after,
            );
            $pages[] = $dns;

            if (!$hasMore) {
                break;
            }
        }

        return $pages;
    }

    /**
     * The keys a read by key asks for, counting the padding it repeats them up to.
     */
    private static function keysRead(string $sql): int
    {
        preg_match(
            '/WHERE entry_id IN \(([?, ]+)\)/',
            $sql,
            $markers,
        );

        return substr_count(
            $markers[1] ?? '',
            '?',
        );
    }

    /**
     * @return list<string>
     */
    private static function numberedRange(
        int $from,
        int $to,
    ): array {
        return array_map(
            self::numbered(...),
            range(
                $from,
                $to,
            ),
        );
    }

    /**
     * The entries the list holds before the first one whose key reaches the assertion under the key's own rule.
     */
    private function walkedAhead(
        StorageListOptions $options,
        SortKey $sortKey,
        string $assertion,
    ): int {
        $ahead = 0;

        foreach ($this->subject->list($options)->entries() as $entry) {
            $values = $this->comparator->valuesOf(
                $entry,
                $sortKey->getAttribute(),
            );
            if ($this->comparator->reaches($values, $sortKey, $assertion)) {
                return $ahead;
            }
            $ahead++;
        }

        return $ahead;
    }

    private function replicaLister(): EntryLister
    {
        return Container::forServer(
            TestServerOptions::replicaOn(PdoConfig::forSqlite(':memory:')),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo)],
        )->get(EntryLister::class);
    }

    private function store(
        string $dn,
        Attribute ...$attributes,
    ): void {
        $this->storage->store(EntryFixture::withUuid(new Entry(
            new Dn($dn),
            ...$attributes,
        )));
    }

    private function matching(
        FilterInterface $filter,
        bool $subtree = true,
    ): StorageListOptions {
        return new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(self::BASE),
                subtree: $subtree,
            ),
            filter: $filter,
        );
    }

    private function groupOf(
        string $name,
        int $members,
    ): void {
        $this->store(
            sprintf('cn=%s,dc=example,dc=com', $name),
            new Attribute('cn', $name),
        );

        for ($i = 0; $i < $members; $i++) {
            $this->store(
                sprintf('cn=%s%d,dc=example,dc=com', $name, $i),
                new Attribute('cn', $name . $i),
            );
            $this->linkTogether(
                $this->pdo,
                strtolower(sprintf('cn=%s,dc=example,dc=com', $name)),
                strtolower(sprintf('cn=%s%d,dc=example,dc=com', $name, $i)),
            );
        }
    }

    /**
     * The linked attributes of every listed entry holding one, keyed by DN and then by returned name.
     *
     * @return array<string, array<string, list<string>>>
     */
    private function linkedValuesByDn(int $cap): array
    {
        $options = new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::present('cn'),
            projection: new EntryProjection(linkCap: $cap),
        );
        $linked = [];

        foreach ($this->subject->list($options)->entries() as $entry) {
            foreach ($entry->getAttributes() as $attribute) {
                if ($attribute->getName() === 'member') {
                    $linked[$entry->getDn()->toString()][$attribute->getDescription()] = array_values($attribute->getValues());
                }
            }
        }

        return $linked;
    }

    /**
     * @param list<string>|null $attributes
     */
    private function allWithCn(?array $attributes = null): StorageListOptions
    {
        return new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::present('cn'),
            projection: new EntryProjection($attributes),
        );
    }

    private function subtreeScope(): ListScope
    {
        return new ListScope(
            baseDn: new Dn(self::BASE),
            subtree: true,
        );
    }

    /**
     * @return list<string>
     */
    private function dns(StorageListOptions $options): array
    {
        $dns = [];
        foreach ($this->subject->list($options)->entries() as $entry) {
            $dns[] = $entry->getDn()->toString();
        }

        return $dns;
    }

    /**
     * @return list<string>
     */
    private function dnsFrom(
        EntryLister $lister,
        FilterInterface $filter,
    ): array {
        $dns = [];
        $options = new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: $filter,
        );

        foreach ($lister->list($options)->entries() as $entry) {
            $dns[] = $entry->getDn()->toString();
        }

        return $dns;
    }

    /**
     * A lister and storage over a fresh database set up with the given substring index.
     *
     * @return array{EntryLister, EntryWriter}
     */
    private function indexed(SubstringIndexMode $mode): array
    {
        $container = Container::forServer(TestServerOptions::forStorage(
            PdoConfig::forSqlite(':memory:')
                ->setSubstringIndexMode($mode),
        ));
        $storage = $container->get(EntryWriter::class);
        $storage->store(EntryFixture::withUuid(new Entry(
            new Dn(self::BASE),
            new Attribute('dc', 'example'),
        )));

        return [
            $container->get(EntryLister::class),
            $storage,
        ];
    }
}
