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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\MysqlDatabaseTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\UnsortedReadContractTests;

use function array_chunk;
use function array_sum;

/**
 * Holds MySQL to the unsorted read contract, in a database of its own per test and gated on MYSQL_DSN.
 */
final class MysqlUnsortedReadsTest extends TestCase
{
    use MysqlDatabaseTrait;
    use UnsortedReadContractTests;

    protected function setUp(): void
    {
        $this->openListStoreOn(
            $this->database->recordingConnection(),
            $this->database->config(),
        );
        $this->subject = $this->container->get(UnsortedReads::class);
    }

    public function test_a_child_list_filters_and_resumes_before_limiting_each_page_of_keys(): void
    {
        $this->storePeople(
            0,
            201,
        );
        $pages = $this->pagesWithin(
            self::childScope(self::BASE),
            Filters::raw('(title=second)'),
            100,
        );

        self::assertSame(
            array_chunk(
                self::unsortedRange(
                    100,
                    201,
                ),
                100,
            ),
            $pages,
        );
        self::assertCount(
            2,
            $this->pdo->runsMatching('child_keys USING (entry_id)'),
        );
    }

    public function test_a_child_list_reads_the_child_flag_without_returning_grandchildren(): void
    {
        $this->storeTeam();
        $entries = $this->subject->stream(new StorageListOptions(
            scope: self::childScope('ou=team,dc=example,dc=com'),
            filter: Filters::present('cn'),
            projection: new EntryProjection(withHasSubordinates: true),
        ))->entries();
        $flags = [];
        foreach ($entries as $entry) {
            $flags[] = $entry->get('hasSubordinates')?->firstValue();
        }

        self::assertSame(
            ['TRUE', 'FALSE', 'FALSE', 'FALSE', 'FALSE', 'FALSE'],
            $flags,
        );
    }

    #[DataProvider('childChecks')]
    public function test_a_page_checked_for_children_reads_only_the_children_of_its_own_entries(
        string $hasSubordinates,
        int $child,
    ): void {
        $this->storePeople(
            0,
            199,
        );
        $this->store(
            'cn=child,' . self::unsortedDn($child),
            new Attribute(
                'cn',
                'child',
            ),
        );
        $before = $this->rowsRead();

        [$entryDNs] = $this->unsortedPage(
            $this->unsortedScope(SubentryVisibility::All),
            Filters::equal(
                'hasSubordinates',
                $hasSubordinates,
            ),
            1,
            null,
        );

        self::assertCount(
            1,
            $entryDNs,
        );
        self::assertLessThan(
            100,
            $this->rowsRead() - $before,
        );
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function childChecks(): array
    {
        return [
            'holding some' => [
                'TRUE',
                0,
            ],
            'holding none' => [
                'FALSE',
                199,
            ],
        ];
    }

    public function test_an_or_across_attributes_merges_overlapping_seeks_before_paging(): void
    {
        $this->storePeople(
            98,
            101,
        );

        self::assertSame(
            [
                [self::unsortedDn(98), self::unsortedDn(99)],
                [self::unsortedDn(100)],
            ],
            $this->unsortedPages(
                Filters::raw('(|(uid=u98)(uid=u100)(sn=first))'),
                2,
            ),
        );
        self::assertNotEmpty($this->pdo->runsMatching(' UNION '));
    }

    public function test_a_paged_subtree_does_not_seek_a_broad_or_arm_outside_its_base_on_every_page(): void
    {
        $this->storeTeam();
        $this->storePeople(
            100,
            229,
        );

        $pages = $this->pagesWithin(
            self::teamScope(),
            Filters::raw('(|(cn=m0)(cn=m1)(cn=m2)(title=second))'),
            2,
        );

        self::assertSame(
            [
                ['cn=m0,ou=team,dc=example,dc=com', 'cn=m1,ou=team,dc=example,dc=com'],
                ['cn=m2,ou=team,dc=example,dc=com'],
            ],
            $pages,
        );
        self::assertEmpty($this->pdo->runsMatching(' UNION '));
    }

    public function test_an_or_across_attributes_over_the_seek_limit_keeps_all_matches(): void
    {
        $this->storePeople(
            0,
            1,
        );

        self::assertSame(
            [[self::unsortedDn(0), self::unsortedDn(1)]],
            $this->unsortedPages(
                Filters::raw('(|(sn=x)(uid=u0)(uid=u2)(uid=u3)(uid=u4)(uid=u5)(uid=u6)(uid=u7)(mail=m1@example.com))'),
                2,
            ),
        );
        self::assertSame(
            [],
            $this->pdo->runsMatching(' UNION '),
        );
    }

    public function test_a_broad_composite_is_left_to_its_own_plan_rather_than_walked(): void
    {
        $this->storeUnsortedNumbered(
            0,
            129,
        );

        $pages = $this->unsortedPages(
            Filters::and(
                Filters::present('cn'),
                Filters::equal(
                    'sn',
                    'x',
                ),
            ),
            5,
        );

        self::assertSame(
            [
                array_chunk(
                    self::unsortedRange(
                        0,
                        129,
                    ),
                    5,
                ),
                false,
            ],
            [
                $pages,
                $this->walked(),
            ],
        );
    }

    private function rowsRead(): int
    {
        $statement = $this->pdo->query("SHOW SESSION STATUS LIKE 'Handler_read%'");
        self::assertNotFalse($statement);

        return (int) array_sum($statement->fetchAll(PDO::FETCH_KEY_PAIR));
    }

    private static function childScope(string $base): ListScope
    {
        return new ListScope(
            new Dn($base),
            subtree: false,
        );
    }
}
