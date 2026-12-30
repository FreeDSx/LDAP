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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnector;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeapReading;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchemaStartup;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexChooser;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnsupportedSchemaVersionException;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use FreeDSx\Ldap\Server\System\Php\PhpIni;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;

final class PdoConnectorTest extends TestCase
{
    private PdoSchemaStartup $schema;

    private PdoErrorFactory $errors;

    private ThrowawaySqliteDatabase $database;

    protected function setUp(): void
    {
        $this->errors = new PdoErrorFactory(PdoDriver::Sqlite);
        $this->schema = new PdoSchemaStartup(
            new PdoSchema(
                new SqliteDialect(),
                $this->errors,
            ),
            new SubstringIndexChooser(
                SubstringIndexMode::None,
                PdoDriver::Sqlite,
                true,
                false,
            ),
            new SubstringIndexSelection(),
            $this->errors,
            true,
        );
        $this->database = ThrowawaySqliteDatabase::create();
    }

    protected function tearDown(): void
    {
        $this->database->drop();
    }

    public function test_it_opens_a_connection_that_throws_and_fetches_associative_rows(): void
    {
        $pdo = $this->connector(PdoConfig::forSqlite(':memory:'))->open();

        self::assertSame(
            PDO::ERRMODE_EXCEPTION,
            $pdo->getAttribute(PDO::ATTR_ERRMODE),
        );
        self::assertSame(
            PDO::FETCH_ASSOC,
            $pdo->getAttribute(PDO::ATTR_DEFAULT_FETCH_MODE),
        );
    }

    public function test_bootstrap_refuses_a_database_newer_than_this_build(): void
    {
        $subject = $this->connector($this->database->config());
        $subject->bootstrap();
        $this->database->connect()->exec(sprintf(
            'UPDATE ldap_schema_version SET version = %d WHERE id = 1',
            PdoSchema::VERSION + 1,
        ));

        $this->expectException(UnsupportedSchemaVersionException::class);

        $subject->bootstrap();
    }

    public function test_a_database_that_cannot_be_opened_is_answered_as_unavailable(): void
    {
        $subject = $this->connector(
            PdoConfig::forSqlite(sys_get_temp_dir() . '/freedsx-missing-' . uniqid() . '/storage.sqlite'),
        );

        try {
            $subject->open();
            self::fail('Expected the open to fail.');
        } catch (StorageIoException $e) {
            self::assertSame(
                ResultCode::UNAVAILABLE,
                $e->getCode(),
            );
            self::assertInstanceOf(
                PDOException::class,
                $e->getPrevious(),
            );
        }
    }

    private function connector(PdoConfig $config): PdoConnector
    {
        return new PdoConnector(
            $config,
            ConnectionSettings::of($config),
            $this->schema,
            $this->errors,
            new SqliteHeapReading(),
            new PhpRuntime(),
            new PhpIni(),
        );
    }
}
