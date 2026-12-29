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

use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\MysqlDatabaseTrait;
use Tests\Support\FreeDSx\Ldap\Storage\BacklinkHolderStorageContractTests;

/**
 * Holds MySQL to the back-link holder contract, in a database of its own per test and gated on MYSQL_DSN.
 */
final class MysqlBacklinkHolderStorageTest extends TestCase
{
    use BacklinkHolderStorageContractTests;
    use MysqlDatabaseTrait;

    protected function backlinkHolderStorage(): StorageConfigInterface
    {
        return $this->database->config();
    }
}
