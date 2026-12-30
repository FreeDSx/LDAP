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

use PDO;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\ConnectionLossTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\DatabaseWaitTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\LinkedReferenceTestsTrait;
use Tests\Integration\FreeDSx\Ldap\Storage\Concern\RenameLockTestsTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawayMysqlDatabase;

/**
 * Re-runs the backend storage suite against real MySQL. Gated on MYSQL_DSN.
 */
class MysqlLdapBackendStorageTest extends LdapBackendStorageTestCase
{
    use ConnectionLossTestsTrait;
    use DatabaseWaitTestsTrait;
    use LinkedReferenceTestsTrait;
    use RenameLockTestsTrait;

    private static ?ThrowawayMysqlDatabase $database = null;

    public static function setUpBeforeClass(): void
    {
        self::$database = ThrowawayMysqlDatabase::createOrSkip();

        parent::setUpBeforeClass();
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();

        self::$database?->drop();
        self::$database = null;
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

    protected static function databaseConnection(): PDO
    {
        return new PDO(
            self::databaseDsn(),
            getenv('MYSQL_USER') ?: 'root',
            getenv('MYSQL_PASSWORD') ?: 'root',
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION],
        );
    }

    private static function databaseDsn(): string
    {
        return (string) self::$database?->dsn();
    }
}
