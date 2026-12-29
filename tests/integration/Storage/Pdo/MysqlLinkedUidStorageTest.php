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
use Tests\Support\FreeDSx\Ldap\Storage\LinkedUidStorageContractTests;

/**
 * Holds MySQL to the linked uid contract, in a database of its own per test and gated on MYSQL_DSN.
 */
final class MysqlLinkedUidStorageTest extends TestCase
{
    use LinkedUidStorageContractTests;
    use MysqlDatabaseTrait;

    protected function uidLinkStorage(): StorageConfigInterface
    {
        return $this->database->config();
    }
}
