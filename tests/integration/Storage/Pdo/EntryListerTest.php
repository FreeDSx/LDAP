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
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\EntryLinkFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class EntryListerTest extends TestCase
{
    use EntryLinkFixtureTrait;
    use PdoListFixtureTrait;

    private EntryLister $subject;

    protected function setUp(): void
    {
        $this->openListStore();
        $this->subject = $this->container->get(EntryLister::class);
    }

    public function test_only_a_list_naming_sort_keys_is_sorted(): void
    {
        $this->store(
            'cn=b,dc=example,dc=com',
            new Attribute(
                'cn',
                'b',
            ),
        );
        $this->store(
            'cn=a,dc=example,dc=com',
            new Attribute(
                'cn',
                'a',
            ),
        );

        $unsorted = $this->listedDNs($this->allWithCn());
        $sortsUnsorted = count($this->pdo->runsMatching('LIMIT ? OFFSET ?'));
        $sorted = $this->listedDNs($this->sortedByCn());

        self::assertSame(
            [
                [
                    'cn=b,dc=example,dc=com',
                    'cn=a,dc=example,dc=com',
                ],
                0,
                [
                    'cn=a,dc=example,dc=com',
                    'cn=b,dc=example,dc=com',
                ],
                1,
            ],
            [
                $unsorted,
                $sortsUnsorted,
                $sorted,
                count($this->pdo->runsMatching('LIMIT ? OFFSET ?')),
            ],
        );
    }

    public function test_a_list_counts_what_it_holds_and_what_sorts_ahead_of_a_typedown(): void
    {
        $this->store(
            'cn=a,dc=example,dc=com',
            new Attribute(
                'cn',
                'a',
            ),
        );
        $this->store(
            'cn=b,dc=example,dc=com',
            new Attribute(
                'cn',
                'b',
            ),
        );
        $options = $this->sortedByCn();

        self::assertSame(
            [2, 1],
            [
                $this->subject->countListed($options),
                $this->subject->countAhead(
                    $options,
                    'b',
                ),
            ],
        );
    }

    public function test_a_projection_that_materializes_nothing_still_yields_the_DNs(): void
    {
        $this->store(
            'cn=bob,dc=example,dc=com',
            new Attribute(
                'sn',
                'x',
            ),
        );

        $entries = iterator_to_array($this->subject->list(new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::equal(
                'sn',
                'x',
            ),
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
            $this->listedDNsFrom(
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
            $this->listedDNsFrom(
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
            $this->listedDNsFrom(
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

    public function test_sqlite_keeps_a_sparse_list_at_the_usual_batch_size(): void
    {
        $this->groupOf(
            'First',
            99,
        );
        $this->groupOf(
            'Next',
            249,
        );
        $this->pdo->forget();

        $members = $this->linkedValuesByDn(1500);

        self::assertCount(
            99,
            $members['cn=First,dc=example,dc=com']['member'],
        );
        self::assertCount(
            249,
            $members['cn=Next,dc=example,dc=com']['member'],
        );
        self::assertCount(
            4,
            $this->pdo->runsMatching('SELECT l.owner_entry_id AS key_entry_id'),
        );
    }

    public function test_a_dense_list_reads_fewer_entries_together_to_keep_their_links_within_the_cap(): void
    {
        $targets = [
            'cn=a,dc=example,dc=com',
            'cn=b,dc=example,dc=com',
            'cn=c,dc=example,dc=com',
        ];
        foreach ($targets as $target) {
            $this->store($target);
        }
        for ($i = 0; $i < 200; $i++) {
            $this->store(
                "cn=team$i,dc=example,dc=com",
                new Attribute(
                    'cn',
                    "team$i",
                ),
                new Attribute(
                    'member',
                    ...$targets,
                ),
            );
        }
        $this->pdo->forget();

        $members = $this->linkedValuesByDn(250);

        self::assertCount(
            200,
            $members,
        );
        self::assertSame(
            $targets,
            $members['cn=team199,dc=example,dc=com']['member'],
        );
        self::assertCount(
            1,
            $this->pdo->runsMatching('HAVING COUNT(*) > ?'),
        );
    }

    public function test_a_list_materializing_nothing_asks_for_no_links(): void
    {
        $this->store(
            'cn=Admins,dc=example,dc=com',
            new Attribute('cn', 'Admins'),
        );
        $this->pdo->prepared = [];

        $this->listedDNs($this->allWithCn(attributes: []));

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

        $this->listedDNs($this->allWithCn(attributes: ['cn']));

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
            $this->listedDNs($this->matching(Filters::equal('member', 'CN=Admins0, DC=Example, DC=Com'))),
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
            $this->listedDNs($this->matching(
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
            $this->listedDNs($this->matching(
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
            $this->listedDNs($this->matching(Filters::equal('member', 'not a dn'))),
        );
    }

    public function test_a_linked_attribute_is_present_only_on_the_entries_holding_one(): void
    {
        $this->groupOf('Admins', 1);

        self::assertSame(
            ['cn=Admins,dc=example,dc=com'],
            $this->listedDNs($this->matching(Filters::present('member'))),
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
            $this->listedDNs($this->matching(Filters::present('member'))),
        );
    }

    public function test_a_filter_without_an_sql_form_below_a_context_root_skips_an_entry_whose_parent_is_not_stored(): void
    {
        $this->store(
            'ou=people,dc=example,dc=com',
            new Attribute(
                'ou',
                'people',
            ),
        );
        $this->store(
            'cn=Orphan,ou=Missing,ou=people,dc=example,dc=com',
            new Attribute(
                'cn',
                'Orphan',
            ),
        );

        self::assertSame(
            ['ou=people,dc=example,dc=com'],
            $this->listedDNsFrom(
                $this->subject,
                Filters::extensible(
                    'cn',
                    'Orphan',
                    'caseExactMatch',
                ),
                'ou=people,dc=example,dc=com',
            ),
        );
    }

    public function test_a_filter_without_an_sql_form_at_a_context_root_lists_an_entry_whose_parent_is_not_stored(): void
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
            $this->listedDNsFrom(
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
            $this->listedDNsFrom(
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
     * @return list<string>
     */
    private function listedDNs(StorageListOptions $options): array
    {
        return self::entryDNs($this->subject->list($options));
    }

    /**
     * @return list<string>
     */
    private function listedDNsFrom(
        EntryLister $lister,
        FilterInterface $filter,
        string $base = self::BASE,
    ): array {
        return self::entryDNs($lister->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn($base),
                subtree: true,
            ),
            filter: $filter,
        )));
    }

    private function sortedByCn(): StorageListOptions
    {
        return new StorageListOptions(
            scope: $this->subtreeScope(),
            filter: Filters::present('cn'),
            sortKeys: [new SortKey('cn')],
        );
    }

    private function replicaLister(): EntryLister
    {
        return Container::forServer(
            TestServerOptions::replicaOn(PdoConfig::forSqlite(':memory:')),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo)],
        )->get(EntryLister::class);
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

    /**
     * A lister and storage over a fresh database set up with the given substring index.
     *
     * @return array{EntryLister, EntryWriter}
     */
    private function indexed(SubstringIndexMode $mode): array
    {
        $container = KeyedNamingContexts::in(Container::forServer(TestServerOptions::forStorage(
            PdoConfig::forSqlite(':memory:')
                ->setSubstringIndexMode($mode),
        )));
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
