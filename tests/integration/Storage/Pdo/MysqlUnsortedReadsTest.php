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

use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\UnsortedReads;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;
use Tests\Support\FreeDSx\Ldap\Pdo\UnsortedReadContractTests;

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
}
