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
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer\EntryWriter;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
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

    private RecordingPdo $pdo;

    private EntryLister $subject;

    private EntryWriter $storage;

    protected function setUp(): void
    {
        $this->pdo = new RecordingPdo('sqlite::memory:');
        (new PdoSchema(new SqliteDialect()))->apply($this->pdo);

        $container = Container::forServer(
            TestServerOptions::sqlite(),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider($this->pdo)],
        );
        $this->subject = $container->get(EntryLister::class);
        $this->storage = $container->get(EntryWriter::class);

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
