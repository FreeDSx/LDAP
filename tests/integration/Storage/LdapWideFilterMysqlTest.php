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

namespace Tests\Integration\FreeDSx\Ldap\Storage;

use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\Query\WideFilterTestsTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

/**
 * Wide filters against MySQL on pcntl, each test in a database of its own.
 */
final class LdapWideFilterMysqlTest extends ServerTestCase
{
    use WideFilterTestsTrait;

    private static ?ThrowawayMysqlDatabase $database = null;

    public function setUp(): void
    {
        $this->requirePcntl();
        self::$database = ThrowawayMysqlDatabase::create();

        if (self::$database === null) {
            self::markTestSkipped('MySQL is not available (set MYSQL_DSN and ensure the server is reachable).');
        }
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    public function tearDown(): void
    {
        parent::tearDown();

        self::$database?->drop();
        self::$database = null;
    }

    protected static function storageExtraArgs(): array
    {
        $database = self::$database;
        assert($database !== null);

        return [
            '--storage=mysql',
            '--mysql-dsn=' . $database->dsn(),
            '--runner=pcntl',
        ];
    }
}
