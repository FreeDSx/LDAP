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

use Tests\Integration\FreeDSx\Ldap\Storage\Concern\ConnectionLossTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\LinkedReferenceTestsTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

/**
 * Re-runs the backend storage suite against real MySQL. Gated on MYSQL_DSN.
 */
class MysqlLdapBackendStorageTest extends LdapBackendStorageTestCase
{
    use ConnectionLossTestsTrait;
    use LinkedReferenceTestsTrait;

    private static ?ThrowawayMysqlDatabase $database = null;

    public static function setUpBeforeClass(): void
    {
        self::$database = ThrowawayMysqlDatabase::create();

        if (self::$database === null) {
            return;
        }

        static::initSharedServer(
            'ldap-backend-storage',
            'tcp',
            static::storageExtraArgs(),
        );
    }

    public static function tearDownAfterClass(): void
    {
        static::tearDownSharedServer();

        self::$database?->drop();
        self::$database = null;
    }

    public function setUp(): void
    {
        if (self::$database === null) {
            self::markTestSkipped('MySQL is not available (set MYSQL_DSN and ensure the server is reachable).');
        }

        parent::setUp();
    }

    /**
     * Declared so a test that restarts the server gets this backend rather than the command's default.
     */
    protected static function storageExtraArgs(): array
    {
        return [
            ...parent::storageExtraArgs(),
            '--storage=mysql',
            '--mysql-dsn=' . self::databaseDsn(),
        ];
    }

    protected static function databaseDsn(): string
    {
        return (string) self::$database?->dsn();
    }
}
