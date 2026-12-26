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
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryLister;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\PdoListFixtureTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

/**
 * Holds MySQL to removing an index key without the one beside it that differs only by trailing spaces, gated on MYSQL_DSN.
 */
final class MysqlTrailingSpaceKeyTest extends TestCase
{
    use PdoListFixtureTrait;

    private const HOLDER = 'cn=holder,dc=example,dc=com';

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
    }

    protected function tearDown(): void
    {
        $this->database?->drop();
    }

    public function test_removing_values_keeps_those_that_only_add_a_trailing_space(): void
    {
        $this->storeHistory(
            'x',
            'x ',
            'y',
            'y ',
        );
        $this->storeHistory(
            'x ',
            'y ',
        );

        self::assertSame(
            [self::HOLDER],
            self::entryDNs($this->subject->list($this->matching(Filters::and(
                Filters::equal(
                    'pwdHistory',
                    'x ',
                ),
                Filters::equal(
                    'pwdHistory',
                    'y ',
                ),
            )))),
        );
    }

    public function test_removing_values_keeps_those_that_only_lack_a_trailing_space(): void
    {
        $this->storeHistory(
            'x ',
            'x',
            'y ',
            'y',
        );
        $this->storeHistory(
            'x',
            'y',
        );

        self::assertSame(
            [self::HOLDER],
            self::entryDNs($this->subject->list($this->matching(Filters::and(
                Filters::equal(
                    'pwdHistory',
                    'x',
                ),
                Filters::equal(
                    'pwdHistory',
                    'y',
                ),
            )))),
        );
    }

    /**
     * Stores the holder with exactly these octet-string values, whose index keys keep every trailing space.
     */
    private function storeHistory(string ...$values): void
    {
        $this->store(
            self::HOLDER,
            new Attribute(
                'cn',
                'holder',
            ),
            new Attribute(
                'pwdHistory',
                ...$values,
            ),
        );
    }
}
