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
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Search\Filter\LessThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

use function array_map;
use function count;
use function is_string;
use function range;
use function str_contains;

/**
 * Holds MySQL to planning a filter of many terms promptly on tables too new to have statistics, gated on MYSQL_DSN.
 */
final class MysqlManyTermFilterTest extends TestCase
{
    use PdoListFixtureTrait;

    private const TERMS = 40;

    /**
     * Each entry by DN, with its cn and its uidNumber.
     *
     * @var array<string, array{string, string}>
     */
    private const PEOPLE = [
        'cn=a,dc=example,dc=com' => [
            'a',
            '5',
        ],
        'cn=b,dc=example,dc=com' => [
            'b',
            '999',
        ],
        'cn=c,ou=people,dc=example,dc=com' => [
            'c',
            '7',
        ],
        'cn=d,dc=example,dc=com' => [
            'd',
            '2000',
        ],
    ];

    private ?ThrowawayMysqlDatabase $database = null;

    private EntryLister $subject;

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
        $this->storeNumberedPeople();
        $this->pdo->forget();
        $this->failSlowReadsFast();
    }

    protected function tearDown(): void
    {
        $this->database?->drop();
    }

    public function test_a_one_level_list_of_many_ordering_terms_is_planned_promptly(): void
    {
        self::assertSame(
            [
                'cn=a,dc=example,dc=com',
                'cn=b,dc=example,dc=com',
            ],
            self::entryDNs($this->subject->list(new StorageListOptions(
                scope: $this->scope(subtree: false),
                filter: $this->manyOrderingTerms(),
            ))),
        );
    }

    public function test_a_sorted_subtree_list_of_many_ordering_terms_is_planned_promptly(): void
    {
        $entryDNs = self::entryDNs($this->subject->list(new StorageListOptions(
            scope: $this->scope(subtree: true),
            filter: $this->manyOrderingTerms(),
            sortKeys: [new SortKey('cn')],
        )));

        self::assertSame(
            [
                [
                    'cn=a,dc=example,dc=com',
                    'cn=b,dc=example,dc=com',
                    'cn=c,ou=people,dc=example,dc=com',
                ],
                1,
            ],
            [
                $entryDNs,
                count($this->pdo->runsMatching('WHERE entry_id IN (')),
            ],
        );
    }

    private function storeNumberedPeople(): void
    {
        $this->store(
            'ou=people,dc=example,dc=com',
            new Attribute(
                'ou',
                'people',
            ),
        );

        foreach (self::PEOPLE as $dn => [$cn, $uidNumber]) {
            $this->store(
                $dn,
                new Attribute(
                    'cn',
                    $cn,
                ),
                new Attribute(
                    'uidNumber',
                    $uidNumber,
                ),
            );
        }
    }

    /**
     * Bounds each read on the test connection to fail a runaway plan in seconds instead of holding the run.
     */
    private function failSlowReadsFast(): void
    {
        $version = $this->pdo->getAttribute(PDO::ATTR_SERVER_VERSION);

        $this->pdo->exec(is_string($version) && str_contains($version, 'MariaDB')
            ? 'SET SESSION max_statement_time = 10'
            : 'SET SESSION max_execution_time = 10000');
    }

    private function scope(bool $subtree): ListScope
    {
        return new ListScope(
            baseDn: new Dn(self::BASE),
            subtree: $subtree,
            subentries: SubentryVisibility::Hide,
        );
    }

    private function manyOrderingTerms(): AndFilter
    {
        return Filters::and(...array_map(
            static fn(int $i): LessThanOrEqualFilter => Filters::lessThanOrEqual(
                'uidNumber',
                (string) (1000 + $i),
            ),
            range(
                0,
                self::TERMS - 1,
            ),
        ));
    }
}
