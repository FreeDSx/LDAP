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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryWalkQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\FilterSelectivity;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\KeyedQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\KeyedRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedListQueries;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PHPUnit\Framework\Attributes\DataProvider;

use function array_chunk;
use function array_key_last;
use function array_map;
use function array_slice;
use function count;
use function range;
use function sprintf;

/**
 * How a store reads an unsorted list in key order: value by value, or walking the entries when a leaf is broad.
 *
 * @mixin \PHPUnit\Framework\TestCase
 */
trait UnsortedReadContractTests
{
    use PdoListFixtureTrait;

    private UnsortedReads $subject;

    public function test_a_dn_only_read_leaves_stored_attributes_out_of_each_exact_batch(): void
    {
        $this->storeUnsortedNumbered(
            0,
            3,
        );
        $stream = $this->subject->stream(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::raw('(sn=x)'),
            projection: new EntryProjection(['sn']),
            bounds: new ReadBounds(sizeHint: 1),
            dnOnlyWhenMatched: true,
        ));

        $entryDNs = [];
        foreach ($stream->entries() as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
            self::assertCount(
                0,
                $entry->getAttributes(),
            );
        }

        self::assertSame(
            self::unsortedRange(
                0,
                3,
            ),
            $entryDNs,
        );
        self::assertCount(
            2,
            $this->pdo->runsMatching('SELECT entry_id, lc_dn, dn'),
        );
        self::assertSame(
            [],
            $this->pdo->runsMatching('SELECT entry_id, lc_dn, dn, attributes'),
        );
    }

    #[DataProvider('filtersNeedingValues')]
    public function test_a_dn_only_read_keeps_the_attributes_needed_to_check_candidates(string $filter): void
    {
        $this->storeUnsortedNumbered(
            0,
            2,
        );
        $stream = $this->subject->stream(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::raw($filter),
            projection: new EntryProjection(['cn', 'sn']),
            dnOnlyWhenMatched: true,
        ));

        self::assertFalse($stream->isPreFiltered);
        $values = [];
        foreach ($stream->entries() as $entry) {
            $values[] = $entry->get('cn')?->firstValue();
        }

        self::assertContains(
            'e00001',
            $values,
        );
        self::assertNotEmpty($this->pdo->runsMatching('SELECT entry_id, lc_dn, dn, attributes'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function filtersNeedingValues(): iterable
    {
        yield 'inexact substring' => ['(cn=e*1)'];
        yield 'narrow driver of a conjunction' => ['(&(cn=e00001)(sn=x))'];
    }

    #[DataProvider('childBatches')]
    public function test_a_size_hint_shrinks_only_the_first_batch_of_an_exact_search(
        string $filter,
        int $sizeHint,
        bool $exact,
        int ...$limits,
    ): void {
        $this->storeUnsortedNumbered(
            0,
            5,
        );
        $stream = $this->subject->stream(new StorageListOptions(
            scope: new ListScope(
                new Dn(self::BASE),
                subtree: false,
            ),
            filter: Filters::raw($filter),
            bounds: new ReadBounds(sizeHint: $sizeHint),
        ));

        self::assertSame(
            $exact,
            $stream->isPreFiltered,
        );
        self::assertSame(
            self::unsortedRange(
                0,
                5,
            ),
            self::entryDNs($stream),
        );
        self::assertSame(
            $limits,
            $this->batchLimits(),
        );
    }

    /**
     * @return array<string, list<string|int|bool>>
     */
    public static function childBatches(): array
    {
        return [
            'exact filter' => [
                '(sn=x)',
                2,
                true,
                3,
                1000,
            ],
            'inexact filter' => [
                '(cn=e*5)',
                1,
                false,
                1000,
            ],
            'no size or lookthrough limit' => [
                '(sn=x)',
                0,
                true,
                1000,
            ],
            'above the batch size' => [
                '(sn=x)',
                1500,
                true,
                1000,
            ],
        ];
    }

    #[DataProvider('hintedSubtrees')]
    public function test_resuming_a_short_first_batch_stays_within_the_lookthrough_ceiling(
        string $filter,
        bool $walks,
    ): void {
        $this->storeUnsortedNumbered(
            0,
            39,
        );
        $stream = $this->subject->stream(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::raw($filter),
            bounds: new ReadBounds(
                lookthroughLimit: 6,
                sizeHint: 2,
            ),
        ));

        self::assertSame(
            self::unsortedRange(
                0,
                6,
            ),
            self::entryDNs($stream),
        );
        self::assertSame(
            [3, 4],
            $this->batchLimits(),
        );
        self::assertSame(
            $walks,
            $this->walked(),
        );
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function hintedSubtrees(): array
    {
        return [
            'seeking a value' => [
                '(sn=x)',
                false,
            ],
            'walking entries' => [
                '(cn=*)',
                true,
            ],
        ];
    }

    #[DataProvider('groupLinkReads')]
    public function test_link_batches_shrink_only_when_the_smaller_span_fits_the_configured_cap(
        int $members,
        int $step,
        int $cap,
        int $reads,
    ): void {
        $expected = $this->storeGroups(
            $this->storeMembers($members),
            $step,
        );
        $this->pdo->forget();

        self::assertSame(
            $expected,
            $this->groupMembers($cap),
        );
        self::assertCount(
            $reads,
            $this->pdo->runsMatching('FROM entry_attribute_links'),
        );
    }

    /**
     * @return iterable<string, array{int, int, int, int}>
     */
    public static function groupLinkReads(): iterable
    {
        yield 'a smaller batch fits the default cap' => [
            21,
            1,
            1500,
            11,
        ];
        yield 'links between matches still count towards the cap' => [
            21,
            2,
            1500,
            15,
        ];
        yield 'a higher cap fits the usual batch' => [
            21,
            1,
            3000,
            5,
        ];
        yield 'a higher cap does not raise the read-ahead limit' => [
            8,
            1,
            3000,
            5,
        ];
    }

    public function test_an_object_class_held_under_either_spelling_is_read_once_in_key_order(): void
    {
        $numbers = range(
            0,
            5,
        );
        foreach ($numbers as $i) {
            $this->storeUnsorted(
                $i,
                new Attribute(
                    'objectClass',
                    $i % 2 === 0
                        ? 'person'
                        : '2.5.6.6',
                ),
            );
        }

        $pages = $this->unsortedPages(
            Filters::equal(
                'objectClass',
                'person',
            ),
            2,
        );

        self::assertSame(
            array_chunk(
                self::unsortedRange(
                    0,
                    5,
                ),
                2,
            ),
            $pages,
        );
        self::assertNotEmpty($this->pdo->runsMatching(' UNION '));
    }

    public function test_an_entry_holding_two_of_the_values_is_read_once_and_the_page_still_fills(): void
    {
        $this->storeUnsorted(
            0,
            new Attribute(
                'sn',
                'a',
                'b',
            ),
        );
        $this->storeUnsorted(
            1,
            new Attribute(
                'sn',
                'a',
            ),
        );
        $this->storeUnsorted(
            2,
            new Attribute(
                'sn',
                'b',
            ),
        );
        $this->storeUnsorted(
            3,
            new Attribute(
                'sn',
                'a',
            ),
        );

        $pages = $this->unsortedPages(
            Filters::or(
                Filters::equal(
                    'sn',
                    'a',
                ),
                Filters::equal(
                    'sn',
                    'b',
                ),
            ),
            3,
        );

        self::assertSame(
            [
                self::unsortedRange(
                    0,
                    2,
                ),
                self::unsortedRange(
                    3,
                    3,
                ),
            ],
            $pages,
        );
    }

    public function test_an_entry_holding_one_value_several_times_does_not_hide_the_next(): void
    {
        $this->storeUnsorted(
            0,
            new Attribute(
                'cn',
                'foo',
            ),
            new Attribute(
                'cn;lang-en',
                'foo',
            ),
            new Attribute(
                'cn;lang-fr',
                'foo',
            ),
        );
        $this->storeUnsorted(
            1,
            new Attribute(
                'cn',
                'foo',
            ),
        );
        $this->storeUnsorted(
            2,
            new Attribute(
                'cn',
                'bar',
            ),
        );

        $pages = $this->unsortedPages(
            Filters::or(
                Filters::equal(
                    'cn',
                    'foo',
                ),
                Filters::equal(
                    'cn',
                    'bar',
                ),
            ),
            2,
        );

        self::assertSame(
            [
                self::unsortedRange(
                    0,
                    1,
                ),
                self::unsortedRange(
                    2,
                    2,
                ),
            ],
            $pages,
        );
    }

    public function test_a_leaf_read_value_by_value_never_counts_its_matches(): void
    {
        $this->storeUnsortedNumbered(
            0,
            39,
        );

        $pages = $this->unsortedPages(
            Filters::equal(
                'sn',
                'x',
            ),
            5,
        );

        self::assertSame(
            [
                array_chunk(
                    self::unsortedRange(
                        0,
                        39,
                    ),
                    5,
                ),
                [],
            ],
            [
                $pages,
                $this->pdo->runsMatching('SELECT COUNT(*) FROM (SELECT 1'),
            ],
        );
    }

    public function test_a_broad_leaf_walks_the_entries_in_key_order_handing_each_over_once(): void
    {
        $this->storeUnsortedNumbered(
            0,
            39,
        );

        $pages = $this->unsortedPages(
            Filters::present('cn'),
            5,
        );

        self::assertSame(
            array_chunk(
                self::unsortedRange(
                    0,
                    39,
                ),
                5,
            ),
            $pages,
        );
        self::assertSame(
            [true, false],
            [
                $this->walked(),
                $this->readMatches(),
            ],
        );
    }

    public function test_a_leaf_is_walked_only_once_its_matches_reach_the_switch_point(): void
    {
        $switchPoint = 12;
        $numbers = range(
            0,
            39,
        );
        foreach ($numbers as $i) {
            $attributes = [new Attribute(
                'cn',
                'x',
            )];
            if ($i < $switchPoint - 1) {
                $attributes[] = new Attribute(
                    'title',
                    'x',
                );
            }
            if ($i < $switchPoint) {
                $attributes[] = new Attribute(
                    'description',
                    'x',
                );
            }
            $this->storeUnsorted(
                $i,
                ...$attributes,
            );
        }

        $this->unsortedPages(
            Filters::present('title'),
            2,
        );
        $walkedBelow = $this->walked();
        $this->unsortedPages(
            Filters::present('description'),
            2,
        );

        self::assertSame(
            [
                false,
                true,
            ],
            [
                $walkedBelow,
                $this->walked(),
            ],
        );
    }

    public function test_a_stretch_too_sparse_to_fill_a_batch_hands_over_to_reading_the_matches(): void
    {
        $this->storeUnsortedNumbered(
            0,
            39,
        );
        $late = range(
            40,
            69,
        );
        foreach ($late as $i) {
            $this->storeUnsorted(
                $i,
                new Attribute(
                    'description',
                    'late',
                ),
            );
        }

        $pages = $this->unsortedPages(
            Filters::present('description'),
            2,
        );

        self::assertSame(
            array_chunk(
                self::unsortedRange(
                    40,
                    69,
                ),
                2,
            ),
            $pages,
        );
        self::assertSame(
            [true, true],
            [
                $this->walked(),
                $this->readMatches(),
            ],
        );
    }

    public function test_a_walk_leaves_subentries_out_or_reads_only_them_as_asked(): void
    {
        $this->storeUnsortedNumbered(
            0,
            29,
        );
        foreach ([30, 31] as $i) {
            $this->storeUnsorted(
                $i,
                new Attribute(
                    'cn',
                    'subentry',
                ),
                new Attribute(
                    'objectClass',
                    'subentry',
                ),
            );
        }
        $hidden = $this->unsortedPages(
            Filters::present('cn'),
            5,
            SubentryVisibility::Hide,
        );

        $only = $this->unsortedPages(
            Filters::present('cn'),
            5,
            SubentryVisibility::Only,
        );

        self::assertSame(
            [
                array_chunk(
                    self::unsortedRange(
                        0,
                        29,
                    ),
                    5,
                ),
                [self::unsortedRange(
                    30,
                    31,
                )],
                true,
            ],
            [
                $hidden,
                $only,
                $this->walked(),
            ],
        );
    }

    public function test_a_walk_reads_whether_each_entry_has_children(): void
    {
        $this->storeUnsortedNumbered(
            0,
            29,
        );
        $this->store(
            'cn=child,' . self::unsortedDn(0),
            new Attribute(
                'cn',
                'child',
            ),
        );
        $flags = [];

        $entries = $this->subject->stream(new StorageListOptions(
            scope: $this->unsortedScope(SubentryVisibility::All),
            filter: Filters::present('cn'),
            projection: new EntryProjection(withHasSubordinates: true),
            bounds: new ReadBounds(slice: new PageSlice(3)),
        ))->entries();
        foreach ($entries as $entry) {
            $flags[$entry->getDn()->toString()] = $entry->get('hasSubordinates')?->firstValue();
        }

        self::assertSame(
            [
                [
                    self::unsortedDn(0) => 'TRUE',
                    self::unsortedDn(1) => 'FALSE',
                    self::unsortedDn(2) => 'FALSE',
                ],
                true,
            ],
            [
                $flags,
                $this->walked(),
            ],
        );
    }

    public function test_a_filter_without_an_sql_form_walks_the_parent_links_a_run_of_keys_at_a_time(): void
    {
        $this->storeTeam();

        $entryDNs = self::entryDNs($this->walkingKeysPer(3)->stream(new StorageListOptions(
            scope: self::teamScope(),
            filter: self::withoutSqlForm(),
        )));

        self::assertSame(
            [
                self::teamDNs(),
                3,
            ],
            [
                $entryDNs,
                count($this->pdo->runsMatching('WITH RECURSIVE subtree')),
            ],
        );
    }

    public function test_a_page_reaching_into_the_next_walk_resumes_past_the_last_entry_handed_over(): void
    {
        $this->storeTeam();
        $this->subject = $this->walkingKeysPer(3);

        self::assertSame(
            array_chunk(
                self::teamDNs(),
                3,
            ),
            $this->pagesWithin(
                self::teamScope(),
                self::withoutSqlForm(),
                3,
            ),
        );
    }

    public function test_a_parent_link_walk_reads_one_past_the_lookthrough_limit_and_no_further(): void
    {
        $this->storeTeam();

        $entryDNs = self::entryDNs($this->walkingKeysPer(3)->stream(new StorageListOptions(
            scope: self::teamScope(),
            filter: self::withoutSqlForm(),
            bounds: new ReadBounds(lookthroughLimit: 4),
        )));

        self::assertSame(
            array_slice(
                self::teamDNs(),
                0,
                5,
            ),
            $entryDNs,
        );
    }

    public function test_a_parent_link_walk_passes_over_entries_gone_once_their_keys_were_read(): void
    {
        $this->storeTeam();
        $reads = $this->walkingKeysPer(
            3,
            new DroppingKeyedRows(
                $this->container->get(PdoConnection::class),
                $this->container->get(KeyedQueries::class),
                [
                    'cn=m1,ou=team,dc=example,dc=com',
                    'cn=m2,ou=team,dc=example,dc=com',
                    'cn=m3,ou=team,dc=example,dc=com',
                ],
            ),
        );

        self::assertSame(
            [
                'ou=team,dc=example,dc=com',
                'cn=m0,ou=team,dc=example,dc=com',
                'cn=g,cn=m0,ou=team,dc=example,dc=com',
                'cn=m4,ou=team,dc=example,dc=com',
                'cn=m5,ou=team,dc=example,dc=com',
            ],
            self::entryDNs($reads->stream(new StorageListOptions(
                scope: self::teamScope(),
                filter: self::withoutSqlForm(),
            ))),
        );
    }

    public function test_a_parent_link_walk_reads_whether_each_entry_has_children(): void
    {
        $this->storeTeam();
        $flags = [];

        $entries = $this->walkingKeysPer(3)->stream(new StorageListOptions(
            scope: self::teamScope(),
            filter: self::withoutSqlForm(),
            projection: new EntryProjection(withHasSubordinates: true),
        ))->entries();
        foreach ($entries as $entry) {
            $flags[$entry->getDn()->toString()] = $entry->get('hasSubordinates')?->firstValue();
        }

        self::assertSame(
            [
                'ou=team,dc=example,dc=com' => 'TRUE',
                'cn=m0,ou=team,dc=example,dc=com' => 'TRUE',
                'cn=g,cn=m0,ou=team,dc=example,dc=com' => 'FALSE',
                'cn=m1,ou=team,dc=example,dc=com' => 'FALSE',
                'cn=m2,ou=team,dc=example,dc=com' => 'FALSE',
                'cn=m3,ou=team,dc=example,dc=com' => 'FALSE',
                'cn=m4,ou=team,dc=example,dc=com' => 'FALSE',
                'cn=m5,ou=team,dc=example,dc=com' => 'FALSE',
            ],
            $flags,
        );
    }

    #[DataProvider('readsFromTheRoot')]
    public function test_a_read_from_the_root_leaves_out_an_excluded_context(
        FilterInterface $filter,
        string $statement,
    ): void {
        $entryDNs = [
            ConfigDn::Root->value,
            'cn=schema,cn=config',
            ...self::unsortedRange(
                0,
                39,
            ),
        ];
        foreach ($entryDNs as $dn) {
            $this->store(
                $dn,
                new Attribute(
                    'cn',
                    'x',
                ),
                new Attribute(
                    'sn',
                    'x',
                ),
                new Attribute(
                    'objectClass',
                    'person',
                ),
            );
        }

        $pages = $this->pagesWithin(
            new ListScope(
                baseDn: new Dn(''),
                subtree: true,
                excludedSuffixes: [new Dn(ConfigDn::Root->value)],
            ),
            $filter,
            5,
        );

        self::assertSame(
            [
                array_chunk(
                    self::unsortedRange(
                        0,
                        39,
                    ),
                    5,
                ),
                true,
            ],
            [
                $pages,
                $this->pdo->runsMatching($statement) !== [],
            ],
        );
    }

    /**
     * Each way of reading an unsorted list, with a statement only that way runs.
     *
     * @return iterable<string, array{FilterInterface, string}>
     */
    public static function readsFromTheRoot(): iterable
    {
        yield 'one value read by value' => [
            Filters::equal(
                'sn',
                'x',
            ),
            'SELECT t.d FROM (',
        ];
        yield 'two spellings read by value and merged' => [
            Filters::equal(
                'objectClass',
                'person',
            ),
            ' UNION ',
        ];
        yield 'a broad leaf walked' => [
            Filters::present('cn'),
            'LIMIT 1 OFFSET ?',
        ];
        yield 'a composed filter driven off one leaf' => [
            Filters::and(
                Filters::equal(
                    'sn',
                    'x',
                ),
                Filters::equal(
                    'objectClass',
                    'person',
                ),
            ),
            'SELECT t.d FROM (',
        ];
    }

    public function test_an_and_is_driven_off_an_or_of_leaves_narrower_than_its_other_parts(): void
    {
        $this->storePeople(
            0,
            19,
        );

        $pages = $this->unsortedPages(
            Filters::and(
                Filters::equal(
                    'objectClass',
                    'person',
                ),
                Filters::or(
                    Filters::equal(
                        'uid',
                        'u3',
                    ),
                    Filters::equal(
                        'mail',
                        'm7@example.com',
                    ),
                ),
            ),
            5,
        );

        self::assertSame(
            [
                [[
                    self::unsortedDn(3),
                    self::unsortedDn(7),
                ]],
                true,
            ],
            [
                $pages,
                $this->pdo->runsMatching(' UNION ') !== [],
            ],
        );
    }

    public function test_an_or_matching_more_between_its_leaves_than_the_probe_cap_drives_nothing(): void
    {
        $this->storePeople(
            0,
            199,
        );

        $pages = $this->unsortedPages(
            Filters::and(
                Filters::equal(
                    'objectClass',
                    'person',
                ),
                Filters::or(
                    Filters::equal(
                        'sn',
                        'first',
                    ),
                    Filters::equal(
                        'title',
                        'second',
                    ),
                ),
            ),
            250,
        );

        self::assertSame(
            [
                [self::unsortedRange(
                    0,
                    199,
                )],
                false,
            ],
            [
                $pages,
                $this->pdo->runsMatching(' UNION ') !== [],
            ],
        );
    }

    public function test_an_or_of_more_leaves_than_the_seek_cap_drives_nothing(): void
    {
        $this->storePeople(
            0,
            19,
        );
        $arms = array_map(
            static fn(string $attribute): FilterInterface => Filters::equal(
                $attribute,
                'none',
            ),
            [
                'mail',
                'sn',
                'title',
                'cn',
                'description',
                'l',
                'ou',
                'st',
            ],
        );

        $this->unsortedPages(
            Filters::and(
                Filters::equal(
                    'objectClass',
                    'person',
                ),
                Filters::or(
                    Filters::equal(
                        'uid',
                        'u3',
                    ),
                    ...$arms,
                ),
            ),
            5,
        );

        self::assertSame(
            [],
            $this->pdo->runsMatching(' UNION '),
        );
    }

    #[DataProvider('wideAndsNamingAValueLast')]
    public function test_a_wide_and_still_reads_by_a_value_it_names_last(FilterInterface $filter): void
    {
        $this->storeUnsortedNumbered(
            0,
            39,
        );
        $stream = $this->subject->stream(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: $filter,
        ));

        self::assertSame(
            [self::unsortedDn(7)],
            self::entryDNs($stream),
        );
    }

    /**
     * @return array<string, array{FilterInterface}>
     */
    public static function wideAndsNamingAValueLast(): array
    {
        $wide = Filters::and(
            ...array_map(
                static fn(int $i): FilterInterface => Filters::greaterThanOrEqual(
                    'sn',
                    "a{$i}",
                ),
                range(
                    1,
                    100,
                ),
            ),
            ...[
                Filters::equal(
                    'cn',
                    'e00007',
                ),
            ],
        );

        return [
            'on its own' => [$wide],
            'nested in another' => [
                Filters::and(
                    Filters::present('cn'),
                    $wide,
                ),
            ],
        ];
    }

    /**
     * Every page of an unsorted read below the base, cut off well past what the fixtures need rather than hanging.
     *
     * @return list<list<string>>
     */
    private function unsortedPages(
        FilterInterface $filter,
        int $size,
        SubentryVisibility $subentries = SubentryVisibility::All,
    ): array {
        return $this->pagesWithin(
            $this->unsortedScope($subentries),
            $filter,
            $size,
        );
    }

    /**
     * Every page of an unsorted read in the scope, cut off well past what the fixtures need rather than hanging.
     *
     * @return list<list<string>>
     */
    private function pagesWithin(
        ListScope $scope,
        FilterInterface $filter,
        int $size,
    ): array {
        $pages = [];
        $after = null;

        for ($i = 0; $i < 50; $i++) {
            [$entryDNs, $after, $hasMore] = $this->unsortedPage(
                $scope,
                $filter,
                $size,
                $after,
            );
            $pages[] = $entryDNs;

            if (!$hasMore) {
                break;
            }
        }

        return $pages;
    }

    /**
     * @return array{list<string>, ?PageCursor, bool}
     */
    private function unsortedPage(
        ListScope $scope,
        FilterInterface $filter,
        int $size,
        ?PageCursor $after,
    ): array {
        $fetched = $this->subject->stream(new StorageListOptions(
            scope: $scope,
            filter: $filter,
            bounds: new ReadBounds(slice: new PageSlice(
                $size,
                $after,
            )),
        ))->fetched();
        $entryDNs = [];

        foreach ($fetched as $entry) {
            $entryDNs[] = $entry->entry->getDn()->toString();
        }
        $batch = $fetched->getReturn();

        return [
            $entryDNs,
            $batch?->cursor,
            $batch->hasMore ?? false,
        ];
    }

    private function walkingKeysPer(
        int $keys,
        ?KeyedRows $keyedRows = null,
    ): UnsortedReads {
        return new UnsortedReads(
            $this->container->get(UnsortedListQueries::class),
            $this->container->get(EntryWalkQueries::class),
            $this->container->get(FilterTranslatorInterface::class),
            $this->container->get(EntryRows::class),
            $this->container->get(FilterSelectivity::class),
            $keyedRows ?? $this->container->get(KeyedRows::class),
            $keys,
        );
    }

    /**
     * A team below the base with a member holding a child, its entries keyed between others beside it.
     */
    private function storeTeam(): void
    {
        $this->store(
            'ou=team,dc=example,dc=com',
            new Attribute(
                'ou',
                'team',
            ),
        );
        $numbers = range(
            0,
            5,
        );
        foreach ($numbers as $i) {
            $this->store(
                "cn=o$i,dc=example,dc=com",
                new Attribute(
                    'cn',
                    "o$i",
                ),
            );
            $this->store(
                "cn=m$i,ou=team,dc=example,dc=com",
                new Attribute(
                    'cn',
                    "m$i",
                ),
            );
            if ($i === 0) {
                $this->store(
                    'cn=g,cn=m0,ou=team,dc=example,dc=com',
                    new Attribute(
                        'cn',
                        'g',
                    ),
                );
            }
        }
    }

    /**
     * @return list<string>
     */
    private static function teamDNs(): array
    {
        return [
            'ou=team,dc=example,dc=com',
            'cn=m0,ou=team,dc=example,dc=com',
            'cn=g,cn=m0,ou=team,dc=example,dc=com',
            'cn=m1,ou=team,dc=example,dc=com',
            'cn=m2,ou=team,dc=example,dc=com',
            'cn=m3,ou=team,dc=example,dc=com',
            'cn=m4,ou=team,dc=example,dc=com',
            'cn=m5,ou=team,dc=example,dc=com',
        ];
    }

    private static function teamScope(): ListScope
    {
        return new ListScope(
            new Dn('ou=team,dc=example,dc=com'),
            true,
        );
    }

    private static function withoutSqlForm(): FilterInterface
    {
        return Filters::extensible(
            'cn',
            'm0',
            'caseExactMatch',
        );
    }

    private function unsortedScope(SubentryVisibility $subentries): ListScope
    {
        return new ListScope(
            new Dn(self::BASE),
            true,
            $subentries,
        );
    }

    /**
     * @return list<int>
     */
    private function batchLimits(): array
    {
        $limits = [];
        foreach ($this->pdo->bindingsMatching('SELECT entry_id, lc_dn, dn, attributes') as $bindings) {
            $limit = $bindings[array_key_last($bindings)][0];
            self::assertIsInt($limit);
            $limits[] = $limit;
        }

        return $limits;
    }

    private function walked(): bool
    {
        return $this->pdo->runsMatching('LIMIT 1 OFFSET ?') !== [];
    }

    private function readMatches(): bool
    {
        return $this->pdo->runsMatching('SELECT t.d FROM (') !== [];
    }

    /**
     * @param list<string> $targets
     * @return array<string, list<string>>
     */
    private function storeGroups(
        array $targets,
        int $step,
    ): array {
        $groups = [];
        for ($i = 0; $i < 500 * $step; $i++) {
            $matches = $i % $step === 0;
            if ($matches) {
                $groups[self::unsortedDn($i)] = $targets;
            }
            $this->storeUnsorted(
                $i,
                new Attribute(
                    'sn',
                    $matches
                        ? 'team'
                        : 'other',
                ),
                new Attribute(
                    'member',
                    ...$targets,
                ),
            );
        }

        return $groups;
    }

    /**
     * @return array<string, string[]>
     */
    private function groupMembers(int $cap): array
    {
        $entries = $this->subject->stream(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn(self::BASE),
                subtree: false,
            ),
            filter: Filters::raw('(sn=team)'),
            projection: new EntryProjection(linkCap: $cap),
        ))->entries();
        $groups = [];
        foreach ($entries as $entry) {
            $groups[$entry->getDn()->toString()] = $entry->get('member')?->getValues() ?? [];
        }

        return $groups;
    }

    private function storeUnsortedNumbered(
        int $from,
        int $to,
    ): void {
        $numbers = range(
            $from,
            $to,
        );
        foreach ($numbers as $i) {
            $this->storeUnsorted(
                $i,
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

    /**
     * People with their own uid and mail, the first hundred surnamed "first" and the rest titled "second".
     */
    private function storePeople(
        int $from,
        int $to,
    ): void {
        $numbers = range(
            $from,
            $to,
        );
        foreach ($numbers as $i) {
            $this->storeUnsorted(
                $i,
                new Attribute(
                    'objectClass',
                    'person',
                ),
                new Attribute(
                    'uid',
                    'u' . $i,
                ),
                new Attribute(
                    'mail',
                    'm' . $i . '@example.com',
                ),
                $i < 100
                    ? new Attribute(
                        'sn',
                        'first',
                    )
                    : new Attribute(
                        'title',
                        'second',
                    ),
            );
        }
    }

    private function storeUnsorted(
        int $i,
        Attribute ...$attributes,
    ): void {
        $this->store(
            self::unsortedDn($i),
            ...$attributes,
        );
    }

    private static function unsortedDn(int $i): string
    {
        return sprintf(
            'cn=e%05d,%s',
            $i,
            self::BASE,
        );
    }

    /**
     * @return list<string>
     */
    private static function unsortedRange(
        int $from,
        int $to,
    ): array {
        return array_map(
            self::unsortedDn(...),
            range(
                $from,
                $to,
            ),
        );
    }
}
