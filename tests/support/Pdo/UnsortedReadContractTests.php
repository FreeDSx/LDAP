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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PHPUnit\Framework\Attributes\DataProvider;

use function array_chunk;
use function array_map;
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

    #[DataProvider('readsFromTheRoot')]
    public function test_a_read_from_the_root_leaves_out_an_excluded_context(
        FilterInterface $filter,
        string $statement,
    ): void {
        $dns = [
            'cn=config',
            'cn=schema,cn=config',
            ...self::unsortedRange(
                0,
                39,
            ),
        ];
        foreach ($dns as $dn) {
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
                excludedSuffixes: [new Dn('cn=config')],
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
            [$dns, $after, $hasMore] = $this->unsortedPage(
                $scope,
                $filter,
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

    private function unsortedScope(SubentryVisibility $subentries): ListScope
    {
        return new ListScope(
            new Dn(self::BASE),
            true,
            $subentries,
        );
    }

    private function walked(): bool
    {
        return $this->pdo->runsMatching('LIMIT 1 OFFSET ?') !== [];
    }

    private function readMatches(): bool
    {
        return $this->pdo->runsMatching('SELECT t.d FROM (') !== [];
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
