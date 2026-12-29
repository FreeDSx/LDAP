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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query\EntryReader;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\EntryLinkReadContractTests;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

/**
 * Holds MySQL to the entry link read contract, in a database of its own per test and gated on MYSQL_DSN.
 */
final class MysqlEntryLinkReadsTest extends TestCase
{
    use EntryLinkReadContractTests;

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
        $this->subject = $this->container->get(EntryReader::class);
    }

    protected function tearDown(): void
    {
        $this->database?->drop();
    }
}
