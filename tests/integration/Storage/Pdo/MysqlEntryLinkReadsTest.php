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
use Tests\Support\FreeDSx\Ldap\Pdo\MysqlDatabaseTrait;

/**
 * Holds MySQL to the entry link read contract, in a database of its own per test and gated on MYSQL_DSN.
 */
final class MysqlEntryLinkReadsTest extends TestCase
{
    use EntryLinkReadContractTests;
    use MysqlDatabaseTrait;

    protected function setUp(): void
    {
        $this->openListStoreOn(
            $this->database->recordingConnection(),
            $this->database->config(),
        );
        $this->subject = $this->container->get(EntryReader::class);
    }
}
