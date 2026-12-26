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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\NamingContextScopingContractTests;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

final class MysqlNamingContextScopingTest extends TestCase
{
    use NamingContextScopingContractTests;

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
        $this->subject = $this->container->get(EntryLister::class);
    }

    protected function tearDown(): void
    {
        $this->database?->drop();
    }

    public function test_an_or_below_the_context_root_probes_only_values_in_that_context(): void
    {
        $this->storePeople();
        $this->storeOther(
            130,
            self::held(),
        );

        self::assertSame(
            ['cn=here,ou=people,dc=example,dc=com'],
            $this->search(
                'ou=people,dc=example,dc=com',
                self::heldByName(),
            ),
        );
        self::assertNotEmpty($this->pdo->runsMatching('LIMIT ?) probe'));
        self::assertNotEmpty($this->pdo->runsMatching(' UNION '));
    }

    public function test_an_or_at_the_context_root_seeks_each_value_without_probing(): void
    {
        $this->storePeople();

        self::assertSame(
            ['cn=here,ou=people,dc=example,dc=com'],
            $this->search(
                'dc=example,dc=com',
                self::heldByName(),
            ),
        );
        self::assertEmpty($this->pdo->runsMatching('LIMIT ?) probe'));
        self::assertNotEmpty($this->pdo->runsMatching(' UNION '));
    }

    public function test_a_sort_and_its_counts_read_each_matching_entry_in_the_context_once(): void
    {
        $this->storeTypedownList();
        $options = self::sortedByCn(Filters::present('sn'));

        self::assertSame(
            [
                'cn=Alice,dc=example,dc=com',
                'cn=bob,dc=example,dc=com',
                'cn=Carol,dc=example,dc=com',
                'cn=Eve,dc=example,dc=com',
                'cn=frank,dc=example,dc=com',
                'cn=Gina,dc=example,dc=com',
                'cn=Hank,ou=people,dc=example,dc=com',
            ],
            self::entryDNs($this->subject->list($options)),
        );
        self::assertSame(
            7,
            $this->subject->countListed($options),
        );
        self::assertSame(
            3,
            $this->subject->countAhead(
                $options,
                'd',
            ),
        );
        self::assertCount(
            3,
            $this->pdo->runsMatching('SELECT DISTINCT s.owner_entry_id AS entry_id'),
        );
    }

    public function test_a_sort_and_its_counts_below_the_context_root_exclude_matches_outside_the_subtree(): void
    {
        $this->storeTypedownList();
        $options = new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn('ou=people,dc=example,dc=com'),
                subtree: true,
            ),
            filter: Filters::present('sn'),
            sortKeys: [new SortKey('cn')],
        );

        self::assertSame(
            ['cn=Hank,ou=people,dc=example,dc=com'],
            self::entryDNs($this->subject->list($options)),
        );
        self::assertSame(
            1,
            $this->subject->countListed($options),
        );
        self::assertSame(
            0,
            $this->subject->countAhead(
                $options,
                'd',
            ),
        );
    }

    private function scopesValueSets(): bool
    {
        return false;
    }

    private function filtersWholeContextByKey(): bool
    {
        return false;
    }
}
