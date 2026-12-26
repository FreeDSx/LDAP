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
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\ListCounts;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SortKeyComparator;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;

final class ListCountsTest extends TestCase
{
    use PdoListFixtureTrait;

    private ListCounts $subject;

    protected function setUp(): void
    {
        $this->openListStore();
        $this->subject = $this->container->get(ListCounts::class);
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
                count(self::entryDNs($this->container->get(EntryLister::class)->list($options))),
                $this->subject->listed($options),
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
            $this->subject->listed(new StorageListOptions(
                scope: $this->subtreeScope(),
                filter: Filters::present('cn'),
                bounds: new ReadBounds(lookthroughLimit: 1),
            )),
        );
    }

    public function test_a_filter_storage_cannot_decide_alone_is_not_counted(): void
    {
        self::assertNull($this->subject->listed($this->matching(Filters::equal(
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
            $this->subject->ahead(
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
            $this->subject->ahead(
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
            $this->subject->ahead(
                $options,
                '8',
            ),
        );
    }

    #[DataProvider('typedownsSqlCannotPlace')]
    public function test_a_typedown_sql_could_order_other_than_its_rule_is_not_counted_ahead(
        FilterInterface $filter,
        ?SortKey $sortKey,
        string $assertion,
    ): void {
        $this->storeTypedownList();

        self::assertNull($this->subject->ahead(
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

    /**
     * The entries the list holds before the first one whose key reaches the assertion under the key's own rule.
     */
    private function walkedAhead(
        StorageListOptions $options,
        SortKey $sortKey,
        string $assertion,
    ): int {
        $comparator = $this->container->get(SortKeyComparator::class);
        $prepared = $comparator->prepare(
            $sortKey,
            $assertion,
        );
        $ahead = 0;

        foreach ($this->container->get(EntryLister::class)->list($options)->entries() as $entry) {
            $values = $comparator->valuesOf(
                $entry,
                $sortKey->getAttribute(),
            );
            if ($comparator->reaches($values, $sortKey, $prepared)) {
                return $ahead;
            }
            $ahead++;
        }

        return $ahead;
    }
}
