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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedReads;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;
use Tests\Support\FreeDSx\Ldap\Pdo\UnsortedReadContractTests;

use function array_chunk;

/**
 * Holds MySQL to the unsorted read contract, in a database of its own per test and gated on MYSQL_DSN.
 */
final class MysqlUnsortedReadsTest extends TestCase
{
    use UnsortedReadContractTests;

    private ?ThrowawayMysqlDatabase $database = null;

    protected function setUp(): void
    {
        $database = ThrowawayMysqlDatabase::create();

        if ($database === null) {
            self::markTestSkipped('MySQL is not available (set MYSQL_DSN and ensure the server is reachable).');
        }
        $this->database = $database;
        $this->openListStoreOn(
            $database->recordingConnection(),
            $database->config(),
        );
        $this->subject = $this->container->get(UnsortedReads::class);
    }

    protected function tearDown(): void
    {
        $this->database?->drop();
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

    private static function childScope(string $base): ListScope
    {
        return new ListScope(
            new Dn($base),
            subtree: false,
        );
    }
}
