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

use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\KeyedRows;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SortedListQuery;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SortedListReader;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\SortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;

final class SortedReadsTest extends TestCase
{
    use PdoListFixtureTrait;

    private SortedReads $subject;

    protected function setUp(): void
    {
        $this->openListStore();
        $this->subject = $this->container->get(SortedReads::class);
    }

    public function test_sorting_keys_off_a_dn_whose_canonical_form_differs_from_its_literal_case(): void
    {
        $this->store(
            'cn=spaced, dc=example,dc=com',
            new Attribute(
                'sn',
                'aaa',
            ),
        );
        $this->store(
            'cn=plain,dc=example,dc=com',
            new Attribute(
                'sn',
                'bbb',
            ),
        );

        self::assertSame(
            ['cn=spaced, dc=example,dc=com', 'cn=plain,dc=example,dc=com'],
            $this->listedDNs(new StorageListOptions(
                scope: $this->subtreeScope(),
                filter: Filters::present('sn'),
                sortKeys: [new SortKey('sn')],
            )),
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
            $this->listedDNs(new StorageListOptions(
                scope: $this->subtreeScope(),
                filter: Filters::present('cn'),
                sortKeys: [SortKey::ascending(
                    'uidNumber',
                    'integerMatch',
                )],
            )),
        );
    }

    public function test_a_sorted_dn_only_read_omits_stored_attributes_from_every_exact_batch(): void
    {
        $this->storeNumbered(4);
        $entryDNs = $this->listedDNs(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::raw('(sn=x)'),
            projection: new EntryProjection(['sn']),
            sortKeys: [SortKey::descending('cn')],
            bounds: new ReadBounds(sizeHint: 1),
            dnOnlyWhenMatched: true,
        ));

        self::assertSame(
            self::numberedRange(
                3,
                0,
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

    public function test_a_sorted_dn_only_read_keeps_the_values_an_inexact_filter_needs(): void
    {
        $this->storeNumbered(2);
        $stream = $this->subject->stream(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::raw('(cn=e*1)'),
            projection: new EntryProjection(['cn']),
            sortKeys: [SortKey::descending('cn')],
            dnOnlyWhenMatched: true,
        ));

        self::assertFalse($stream->isPreFiltered);
        self::assertSame(
            'e00001',
            $stream->entries()->current()->get('cn')?->firstValue(),
        );
    }

    public function test_a_sorted_list_sorts_ten_thousand_keys_at_a_time_and_reads_its_entries_by_key(): void
    {
        $this->storeNumbered(10_001);

        $entryDNs = $this->listedDNs($this->sortedByCn());

        self::assertSame(
            [
                10_001,
                self::numbered(0),
                self::numbered(10_000),
                2,
                21,
            ],
            [
                count($entryDNs),
                $entryDNs[0],
                $entryDNs[10_000],
                count($this->pdo->runsMatching('LIMIT ? OFFSET ?')),
                count($this->pdo->runsMatching('WHERE entry_id IN (')),
            ],
        );
    }

    public function test_stopping_one_past_the_size_limit_reads_only_the_first_batch(): void
    {
        $this->storeNumbered(16);
        $options = $this->sortedByCn(new ReadBounds(sizeHint: 2));
        $entryDNs = [];
        foreach ($this->subject->stream($options)->entries() as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
            if (count($entryDNs) === 3) {
                break;
            }
        }

        self::assertSame(
            self::numberedRange(
                0,
                2,
            ),
            $entryDNs,
        );
        self::assertSame(
            [3],
            $this->entriesPerRead(),
        );
    }

    #[DataProvider('sortedBatches')]
    public function test_only_the_first_entry_read_of_an_exact_sort_takes_the_size_hint(
        string $filter,
        int $sizeHint,
        int $lookthrough,
        int ...$batches,
    ): void {
        $this->storeNumbered(16);
        $entryDNs = $this->listedDNs(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::raw($filter),
            sortKeys: [new SortKey('cn')],
            bounds: new ReadBounds(
                lookthroughLimit: $lookthrough,
                sizeHint: $sizeHint,
            ),
        ));

        self::assertSame(
            self::numberedRange(
                0,
                array_sum($batches) - 1,
            ),
            $entryDNs,
        );
        self::assertSame(
            $batches,
            $this->entriesPerRead(),
        );
        self::assertCount(
            1,
            $this->pdo->runsMatching('LIMIT ? OFFSET ?'),
        );
    }

    /**
     * @return array<string, list<string|int>>
     */
    public static function sortedBatches(): array
    {
        return [
            'one past the size limit then the rest of the window' => [
                '(sn=x)',
                2,
                0,
                3,
                13,
            ],
            'one past the lookthrough limit across both reads' => [
                '(sn=x)',
                2,
                6,
                3,
                4,
            ],
            'a tighter lookthrough limit' => [
                '(sn=x)',
                8,
                3,
                4,
            ],
            'an inexact filter' => [
                '(cn=e*5)',
                2,
                0,
                16,
            ],
            'no limits' => [
                '(sn=x)',
                0,
                0,
                16,
            ],
        ];
    }

    public function test_a_sorted_paged_walk_sorts_once_for_each_window_it_reads_through(): void
    {
        $this->storeNumbered(10);

        $pages = $this->sortedPages(
            $this->readsSortingWindowsOf(4),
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
            $this->readsSortingWindowsOf(8),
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
            $this->readsSortingWindowsOf(4),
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
        $reads = $this->readsSortingWindowsOf(20);
        [, $afterFirst] = $this->sortedPage(
            $reads,
            2,
            null,
        );
        [, $afterSecond] = $this->sortedPage(
            $reads,
            2,
            $afterFirst,
        );
        $readsBefore = count($this->pdo->runsMatching('WHERE entry_id IN ('));

        $this->sortedPage(
            $reads,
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
        $reads = $this->readsSortingWindowsOf(10);
        [, $afterFirst] = $this->sortedPage(
            $reads,
            3,
            null,
        );
        [, $afterSecond] = $this->sortedPage(
            $reads,
            3,
            $afterFirst,
        );
        $this->storage->remove(new Dn(self::numbered(4)));

        [$third] = $this->sortedPage(
            $reads,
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
        $reads = $this->readsSortingWindowsOf(4);
        [, $afterFirst] = $this->sortedPage(
            $reads,
            2,
            null,
        );
        [, $afterSecond] = $this->sortedPage(
            $reads,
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
            $reads,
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

        $entries = $this->subject->stream(new StorageListOptions(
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

    /**
     * @return list<string>
     */
    private function listedDNs(StorageListOptions $options): array
    {
        return self::entryDNs($this->subject->stream($options));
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
            $this->pdo->forget();
        }
    }

    private static function numbered(int $i): string
    {
        return sprintf(
            'cn=e%05d,dc=example,dc=com',
            $i,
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

    private function sortedByCn(ReadBounds $bounds = new ReadBounds()): StorageListOptions
    {
        return new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::equal(
                'sn',
                'x',
            ),
            sortKeys: [new SortKey('cn')],
            bounds: $bounds,
        );
    }

    private function readsSortingWindowsOf(int $keys): SortedReads
    {
        return $this->listContainer([SortedListReader::class => new SortedListReader(
            $this->container->get(KeyedRows::class),
            $this->container->get(SortedListQuery::class),
            $keys,
        )])->get(SortedReads::class);
    }

    /**
     * One page of the sorted list, resumed as paging resumes it: keeping a window on every page after the first.
     *
     * @return array{list<string>, ?PageCursor, bool}
     */
    private function sortedPage(
        SortedReads $reads,
        int $size,
        ?PageCursor $after,
    ): array {
        $bounds = new ReadBounds(slice: new PageSlice(
            $size,
            $after,
            null,
            $after !== null,
        ));
        $fetched = $reads->stream($this->sortedByCn($bounds))->fetched();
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

    /**
     * Every page of the sorted list, cut off well past what the fixtures need rather than hanging.
     *
     * @return list<list<string>>
     */
    private function sortedPages(
        SortedReads $reads,
        int $size,
    ): array {
        $pages = [];
        $after = null;

        for ($i = 0; $i < 20; $i++) {
            [$entryDNs, $after, $hasMore] = $this->sortedPage(
                $reads,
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
     * @return list<int>
     */
    private function entriesPerRead(): array
    {
        $query = 'WHERE entry_id IN (';
        $bindings = $this->pdo->bindingsMatching($query);
        $counts = [];
        foreach ($this->pdo->runsMatching($query) as $index => $sql) {
            $keys = array_slice(
                $bindings[$index],
                0,
                self::keysRead($sql),
            );
            $distinct = [];
            foreach ($keys as [$key]) {
                self::assertIsInt($key);
                $distinct[$key] = true;
            }
            $counts[] = count($distinct);
        }

        return $counts;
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
}
