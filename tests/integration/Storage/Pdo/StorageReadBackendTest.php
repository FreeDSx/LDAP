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
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\StorageReadBackend;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class StorageReadBackendTest extends TestCase
{
    private const BASE = 'dc=example,dc=com';

    private StorageReadBackend $subject;

    private LdapImporter $importer;

    protected function setUp(): void
    {
        $container = KeyedNamingContexts::in(Container::forServer(TestServerOptions::sqlite()));
        $this->subject = $container->get(StorageReadBackend::class);
        $this->importer = $container->get(LdapImporter::class);

        $this->importer->importEntries([
            new Entry(
                new Dn(self::BASE),
                new Attribute('dc', 'example'),
            ),
            new Entry(
                new Dn('cn=Alice,dc=example,dc=com'),
                new Attribute('cn', 'Alice'),
                new Attribute('userPassword', 'secret'),
            ),
        ]);
    }

    public function test_a_composed_and_drives_off_a_leaf_and_the_rest_is_verified(): void
    {
        $this->seed(
            new Entry(
                new Dn('cn=bob,dc=example,dc=com'),
                new Attribute('cn', 'bob'),
                new Attribute('sn', 'common'),
                new Attribute('objectClass', 'person'),
            ),
            new Entry(
                new Dn('cn=carol,dc=example,dc=com'),
                new Attribute('cn', 'carol'),
                new Attribute('sn', 'common'),
                new Attribute('objectClass', 'device'),
            ),
        );

        // Both match sn=common, so only the re-check of the other branch can leave carol out.
        self::assertSame(
            ['cn=bob,dc=example,dc=com'],
            $this->searchDNs(Filters::and(
                Filters::equal('sn', 'common'),
                Filters::equal('objectClass', 'person'),
            )),
        );
    }

    public function test_a_composed_and_with_no_matching_leaf_returns_nothing(): void
    {
        self::assertSame(
            [],
            $this->searchDNs(Filters::and(
                Filters::equal('objectClass', 'person'),
                Filters::equal('cn', 'nobody'),
            )),
        );
    }

    public function test_an_infix_search_finds_matches_and_rejects_trigram_over_selection(): void
    {
        $this->seed(
            new Entry(
                new Dn('uid=match,dc=example,dc=com'),
                new Attribute('uid', 'match'),
                new Attribute('cn', 'blacksmith'),
            ),
            new Entry(
                new Dn('uid=scatter,dc=example,dc=com'),
                new Attribute('uid', 'scatter'),
                new Attribute('cn', 'smi mit ith'),
            ),
        );

        self::assertSame(
            ['uid=match,dc=example,dc=com'],
            $this->searchDNs(Filters::contains('cn', 'smith')),
        );
    }

    public function test_a_single_level_search_returns_direct_children_only(): void
    {
        $this->seed(new Entry(
            new Dn('cn=Sub,cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Sub'),
        ));

        self::assertSame(
            ['cn=Alice,dc=example,dc=com'],
            $this->foundDNs((new SearchRequest(new AndFilter()))
                ->base(self::BASE)
                ->useSingleLevelScope()),
        );
    }

    public function test_a_subtree_search_includes_the_base_and_every_descendant(): void
    {
        $this->seed(new Entry(
            new Dn('cn=Sub,cn=Alice,dc=example,dc=com'),
            new Attribute('cn', 'Sub'),
        ));

        self::assertEqualsCanonicalizing(
            [
                'dc=example,dc=com',
                'cn=Alice,dc=example,dc=com',
                'cn=Sub,cn=Alice,dc=example,dc=com',
            ],
            $this->searchDNs(new AndFilter()),
        );
    }

    public function test_an_option_bearing_equality_filter_matches_only_the_subtype(): void
    {
        $this->seed(
            new Entry(
                new Dn('uid=tagged,dc=example,dc=com'),
                new Attribute('uid', 'tagged'),
                new Attribute('cn;lang-en', 'shared'),
            ),
            new Entry(
                new Dn('uid=plain,dc=example,dc=com'),
                new Attribute('uid', 'plain'),
                new Attribute('cn', 'shared'),
            ),
        );

        self::assertSame(
            ['uid=tagged,dc=example,dc=com'],
            $this->searchDNs(Filters::equal('cn;lang-en', 'shared')),
        );
        self::assertEqualsCanonicalizing(
            ['uid=tagged,dc=example,dc=com', 'uid=plain,dc=example,dc=com'],
            $this->searchDNs(Filters::equal('cn', 'shared')),
        );
    }

    public function test_a_lowercase_filter_matches_a_mixed_case_attribute(): void
    {
        $this->seed(new Entry(
            new Dn('cn=mixed,dc=example,dc=com'),
            new Attribute('cn', 'mixed'),
            new Attribute('displayName', 'Shown'),
        ));

        self::assertSame(
            ['cn=mixed,dc=example,dc=com'],
            $this->searchDNs(Filters::equal('displayname', 'Shown')),
        );
    }

    public function test_an_inexact_filter_trips_the_lookthrough_limit(): void
    {
        $backend = $this->seededBackend(
            self::sqliteWith(new SearchLimitSettings(maxSearchLookthrough: 2)),
            ...$this->namedEntries(['Ann', 'Bob', 'Cyd']),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->foundDNs(
            (new SearchRequest(Filters::endsWith('cn', 'x')))
                ->base(self::BASE)
                ->useSubtreeScope(),
            $backend,
        );
    }

    public function test_an_exact_filter_within_the_lookthrough_limit_returns_every_match(): void
    {
        $backend = $this->seededBackend(
            self::sqliteWith(new SearchLimitSettings(maxSearchLookthrough: 5)),
            ...$this->namedEntries(
                ['Ann', 'Bob', 'Cyd', 'Dan', 'Eve'],
                new Attribute('st', 'dup'),
            ),
        );

        self::assertCount(
            5,
            $this->foundDNs(
                (new SearchRequest(Filters::equal('st', 'dup')))
                    ->base(self::BASE)
                    ->useSubtreeScope(),
                $backend,
            ),
        );
    }

    public function test_an_exact_filter_trips_the_lookthrough_limit(): void
    {
        $backend = $this->seededBackend(
            self::sqliteWith(new SearchLimitSettings(maxSearchLookthrough: 2)),
            ...$this->namedEntries(
                ['Ann', 'Bob', 'Cyd', 'Dan', 'Eve'],
                new Attribute('st', 'dup'),
            ),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $this->foundDNs(
            (new SearchRequest(Filters::equal('st', 'dup')))
                ->base(self::BASE)
                ->useSubtreeScope(),
            $backend,
        );
    }

    #[DataProvider('lookthroughLimitsACountFits')]
    public function test_a_count_the_lookthrough_limit_allows_is_every_match(int $lookthrough): void
    {
        assert($lookthrough >= 0);

        self::assertSame(
            5,
            $this->duplicatesBackend($lookthrough)->countMatches(
                $this->duplicatesSearch(),
                SubentryVisibility::All,
            ),
        );
    }

    /**
     * @return Generator<string, array{int}>
     */
    public static function lookthroughLimitsACountFits(): Generator
    {
        yield 'a limit the count reaches' => [5];
        yield 'no limit' => [0];
    }

    public function test_a_count_past_the_lookthrough_limit_is_refused(): void
    {
        $backend = $this->duplicatesBackend(4);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $backend->countMatches(
            $this->duplicatesSearch(),
            SubentryVisibility::All,
        );
    }

    public function test_a_base_object_search_is_not_counted(): void
    {
        self::assertNull($this->subject->countMatches(
            (new SearchRequest(Filters::present('cn')))
                ->base('cn=Alice,dc=example,dc=com')
                ->useBaseScope(),
            SubentryVisibility::All,
        ));
    }

    public function test_a_base_object_search_is_not_counted_ahead(): void
    {
        self::assertNull($this->subject->countAhead(
            (new SearchRequest(Filters::present('cn')))
                ->base('cn=Alice,dc=example,dc=com')
                ->useBaseScope(),
            SubentryVisibility::All,
            new ControlBag(new SortingControl(SortKey::ascending('cn'))),
            'alice',
        ));
    }

    public function test_a_typedown_counts_ahead_only_the_subentries_its_search_holds(): void
    {
        $this->seed(
            new Entry(
                new Dn('cn=Ann,dc=example,dc=com'),
                new Attribute(
                    'cn',
                    'Ann',
                ),
                new Attribute(
                    'sn',
                    'b',
                ),
            ),
            new Entry(
                new Dn('cn=policy,dc=example,dc=com'),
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
                    'a',
                ),
            ),
        );
        $countAhead = fn(SubentryVisibility $subentries): ?int => $this->subject->countAhead(
            (new SearchRequest(Filters::present('cn')))
                ->base(self::BASE)
                ->useSubtreeScope(),
            $subentries,
            new ControlBag(new SortingControl(SortKey::ascending('sn'))),
            'c',
        );

        self::assertSame(
            [1, 2],
            [
                $countAhead(SubentryVisibility::Hide),
                $countAhead(SubentryVisibility::All),
            ],
        );
    }

    public function test_a_subtree_base_does_not_match_a_suffix_collision_through_an_escaped_comma(): void
    {
        $this->seed(new Entry(
            new Dn('cn=Doe\,John,dc=example,dc=com'),
            new Attribute('cn', 'Doe,John'),
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->foundDNs((new SearchRequest(new AndFilter()))
            ->base('John,dc=example,dc=com')
            ->useSubtreeScope());
    }

    public function test_a_subtree_search_includes_an_entry_with_an_escaped_comma_under_its_parent(): void
    {
        $this->seed(new Entry(
            new Dn('cn=Doe\,John,dc=example,dc=com'),
            new Attribute('cn', 'Doe,John'),
        ));

        self::assertContains(
            'cn=Doe\,John,dc=example,dc=com',
            $this->searchDNs(new AndFilter()),
        );
    }

    public function test_a_compare_matches_a_linked_value_the_read_stopped_short_of(): void
    {
        self::assertTrue($this->subject->compare(
            $this->boundedGroup(),
            Filters::equal('member', 'cn=Third,dc=example,dc=com'),
        ));
    }

    public function test_a_compare_matches_a_value_past_the_bound_spelled_differently(): void
    {
        self::assertTrue($this->subject->compare(
            $this->boundedGroup(),
            Filters::equal('member', 'CN=Third, DC=Example, DC=Com'),
        ));
    }

    public function test_a_compare_does_not_match_a_linked_value_the_group_does_not_hold(): void
    {
        self::assertFalse($this->subject->compare(
            $this->boundedGroup(),
            Filters::equal('member', 'cn=Alice,dc=example,dc=com'),
        ));
    }

    public function test_a_compare_past_the_bound_matches_a_unique_member_by_its_name_and_uid(): void
    {
        $group = $this->boundedGroup(
            'uniqueMember',
            'groupOfUniqueNames',
            "#'0101'B",
        );

        self::assertSame(
            [true, false, false],
            [
                $this->subject->compare(
                    $group,
                    Filters::equal(
                        'uniqueMember',
                        "cn=Third,dc=example,dc=com#'0101'B",
                    ),
                ),
                $this->subject->compare(
                    $group,
                    Filters::equal(
                        'uniqueMember',
                        'cn=Third,dc=example,dc=com',
                    ),
                ),
                $this->subject->compare(
                    $group,
                    Filters::equal(
                        'uniqueMember',
                        "cn=Third,dc=example,dc=com#'1111'B",
                    ),
                ),
            ],
        );
    }

    public function test_a_server_wide_linked_value_cap_bounds_what_a_search_returns(): void
    {
        $backend = $this->seededBackend(
            self::sqliteWith(new SearchLimitSettings(maxLinkedValues: 1)),
            ...$this->namedEntries([]),
            ...self::groupOfThree(),
        );

        $group = $backend->search(
            (new SearchRequest(Filters::equal(
                'cn',
                'Admins',
            )))
                ->base(self::BASE)
                ->useSubtreeScope(),
            SubentryVisibility::All,
        )->entries()->current();

        self::assertSame(
            ['member;range=0-0' => 1],
            array_map(
                static fn(Attribute $attribute): int => count($attribute->getValues()),
                array_filter(
                    self::attributesByDescription($group),
                    static fn(string $description): bool => str_starts_with(
                        $description,
                        'member',
                    ),
                    ARRAY_FILTER_USE_KEY,
                ),
            ),
        );
    }

    /**
     * A group read under a bound that leaves all but one of its members unread.
     */
    private function boundedGroup(
        string $attribute = 'member',
        string $objectClass = 'groupOfNames',
        string $uid = '',
    ): Entry {
        $this->seed(...self::groupOfThree(
            $attribute,
            $objectClass,
            $uid,
        ));

        $group = $this->subject->getOrFail(
            new Dn('cn=Admins,dc=example,dc=com'),
            new EntryProjection(linkCap: 1),
        );

        self::assertCount(
            1,
            $group->get($attribute)?->getValues() ?? [],
        );

        return $group;
    }

    /**
     * Three members and the group that names them all, members first.
     *
     * @return list<Entry>
     */
    private static function groupOfThree(
        string $attribute = 'member',
        string $objectClass = 'groupOfNames',
        string $uid = '',
    ): array {
        $members = [];
        foreach (['First', 'Second', 'Third'] as $name) {
            $members[] = new Entry(
                new Dn("cn={$name},dc=example,dc=com"),
                new Attribute('cn', $name),
            );
        }

        return [
            ...$members,
            new Entry(
                new Dn('cn=Admins,dc=example,dc=com'),
                new Attribute('cn', 'Admins'),
                new Attribute(
                    'objectClass',
                    $objectClass,
                ),
                new Attribute(
                    $attribute,
                    ...array_map(
                        static fn(Entry $entry): string => $entry->getDn()->toString() . $uid,
                        $members,
                    ),
                ),
            ),
        ];
    }

    /**
     * @return array<string, Attribute>
     */
    private static function attributesByDescription(?Entry $entry): array
    {
        $attributes = [];
        foreach ($entry?->getAttributes() ?? [] as $attribute) {
            $attributes[$attribute->getDescription()] = $attribute;
        }

        return $attributes;
    }

    /**
     * Bulk load, so the fixture carries its operational attributes without the write pipeline being involved.
     */
    private function seed(Entry ...$entries): void
    {
        $this->importer->importEntries($entries);
    }

    /**
     * @return list<string>
     */
    private function searchDNs(FilterInterface $filter): array
    {
        return $this->foundDNs((new SearchRequest($filter))
            ->base(self::BASE)
            ->useSubtreeScope());
    }

    /**
     * @return list<string>
     */
    private function foundDNs(
        SearchRequest $request,
        ?StorageReadBackend $backend = null,
    ): array {
        $entryDNs = [];
        foreach (($backend ?? $this->subject)->search($request, SubentryVisibility::All)->entries() as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
        }

        return $entryDNs;
    }

    /**
     * A backend over a fresh store, seeded with the given entries, for tests needing options the shared fixture lacks.
     */
    private function seededBackend(
        ServerOptions $options,
        Entry ...$entries,
    ): StorageReadBackend {
        $container = KeyedNamingContexts::in(Container::forServer($options));
        $container->get(LdapImporter::class)->importEntries($entries);

        return $container->get(StorageReadBackend::class);
    }

    /**
     * @param non-negative-int $lookthrough
     */
    private function duplicatesBackend(int $lookthrough): StorageReadBackend
    {
        return $this->seededBackend(
            self::sqliteWith(new SearchLimitSettings(maxSearchLookthrough: $lookthrough)),
            ...$this->namedEntries(
                ['Ann', 'Bob', 'Cyd', 'Dan', 'Eve'],
                new Attribute(
                    'st',
                    'dup',
                ),
            ),
        );
    }

    private static function sqliteWith(SearchLimitSettings $limits): ServerOptions
    {
        $options = TestServerOptions::sqlite();
        $options->getInitialSettings()->setSearchLimits($limits);

        return $options;
    }

    private function duplicatesSearch(): SearchRequest
    {
        return (new SearchRequest(Filters::equal(
            'st',
            'dup',
        )))
            ->base(self::BASE)
            ->useSubtreeScope();
    }

    /**
     * @param list<string> $names
     *
     * @return list<Entry> a naming context and one entry per name beneath it
     */
    private function namedEntries(
        array $names,
        Attribute ...$shared,
    ): array {
        $entries = [new Entry(new Dn(self::BASE), new Attribute('dc', 'example'))];
        foreach ($names as $cn) {
            $entries[] = new Entry(
                new Dn("cn={$cn},dc=example,dc=com"),
                new Attribute('cn', $cn),
                ...$shared,
            );
        }

        return $entries;
    }
}
