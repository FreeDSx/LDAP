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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\StorageConnections;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryWalk;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\FilterSelectivity;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;

use function array_map;
use function range;
use function strval;

final class FilterSelectivityTest extends TestCase
{
    use PdoListFixtureTrait;

    private FilterSelectivity $subject;

    protected function setUp(): void
    {
        $this->openListStore();
        $this->subject = $this->container->get(FilterSelectivity::class);

        $this->storeMatch('cn=here,dc=example,dc=com');
        $this->store(
            'o=other',
            new Attribute(
                'o',
                'other',
            ),
        );
        for ($i = 0; $i < 60; $i++) {
            $this->storeMatch("cn=n$i,o=other");
        }
    }

    public function test_leaves_counted_within_a_naming_context_count_only_its_rows(): void
    {
        $leaf = $this->leafOf(Filters::equal(
            'cn',
            'match',
        ));

        self::assertSame(
            [
                1,
                61,
            ],
            [
                $this->subject->countTogether(
                    [$leaf],
                    128,
                    $this->contextOf('dc=example,dc=com'),
                ),
                $this->subject->countTogether(
                    [$leaf],
                    128,
                ),
            ],
        );
    }

    public function test_a_lone_leaf_narrow_within_its_context_is_read_by_its_matches_rather_than_walked(): void
    {
        $filter = Filters::present('description');

        self::assertSame(
            [
                false,
                true,
            ],
            [
                $this->walks(
                    $filter,
                    $this->contextOf('dc=example,dc=com'),
                ),
                $this->walks($filter),
            ],
        );
    }

    public function test_a_composite_is_weighed_by_the_sets_it_reads_within_the_context_it_was_translated_for(): void
    {
        $filter = Filters::and(
            Filters::present('description'),
            Filters::present('cn'),
        );

        self::assertSame(
            [
                false,
                true,
            ],
            [
                $this->walks(
                    $filter,
                    $this->contextOf('dc=example,dc=com'),
                ),
                $this->walks($filter),
            ],
        );
    }

    public function test_a_composite_weighing_a_linked_value_counts_the_links_in_a_scoped_search(): void
    {
        $this->walks(
            Filters::and(
                Filters::equal(
                    'member',
                    'cn=here,dc=example,dc=com',
                ),
                Filters::not(Filters::equal(
                    'cn',
                    'x',
                )),
            ),
            $this->contextOf('dc=example,dc=com'),
        );

        self::assertNotEmpty($this->pdo->runsMatching('FROM entry_attribute_links l'));
    }

    #[TestWith([1_999, false])]
    #[TestWith([2_000, true])]
    public function test_a_filter_takes_long_from_2000_matches_on_where_long_reads_run_apart(
        int $matches,
        bool $takesLong,
    ): void {
        $this->pdo->exec('UPDATE entry_attribute_values SET value_id = 100000 WHERE value_id = 1');
        $connections = new SharedPdoConnectionProvider($this->pdo);
        $this->container = $this->listContainer([
            StorageConnections::class => new StorageConnections(
                $connections,
                $connections,
                $connections,
            ),
        ]);
        $this->store(
            'cn=many,dc=example,dc=com',
            new Attribute(
                'mail',
                ...array_map(
                    strval(...),
                    range(
                        1,
                        $matches,
                    ),
                ),
            ),
        );

        self::assertSame(
            $takesLong,
            $this->container
                ->get(FilterSelectivity::class)
                ->takesLong(
                    $this->translated(Filters::present('mail')),
                    null,
                ),
        );
    }

    private function storeMatch(string $dn): void
    {
        $this->store(
            $dn,
            new Attribute(
                'cn',
                'match',
            ),
            new Attribute(
                'description',
                'described',
            ),
        );
    }

    private function walks(
        FilterInterface $filter,
        ?int $namingContextId = null,
    ): bool {
        return $this->subject->walkOf(
            $this->translated(
                $filter,
                $namingContextId,
            ),
            1,
        ) instanceof EntryWalk;
    }

    private function translated(
        FilterInterface $filter,
        ?int $namingContextId = null,
    ): SqlFilterResult {
        $result = $this->container
            ->get(FilterTranslatorInterface::class)
            ->translate(
                $filter,
                $namingContextId,
            );
        self::assertNotNull($result);

        return $result;
    }

    private function leafOf(FilterInterface $filter): SidecarLeaf
    {
        $leaf = $this->translated($filter)->shape->driver;
        self::assertNotNull($leaf);

        return $leaf;
    }

    private function contextOf(string $dn): int
    {
        $statement = $this->pdo->prepare('SELECT naming_context_id FROM entries WHERE lc_dn = ?');
        self::assertNotFalse($statement);
        $statement->execute([$dn]);
        $id = $statement->fetchColumn();
        self::assertIsNumeric($id);

        return (int) $id;
    }
}
