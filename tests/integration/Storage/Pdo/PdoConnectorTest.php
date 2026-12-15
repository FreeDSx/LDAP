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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnector;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeapReading;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchemaStartup;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexChooser;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use PDO;
use PDOException;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\SqliteTableNamesTrait;

final class PdoConnectorTest extends TestCase
{
    use SqliteTableNamesTrait;

    private PdoConfig $config;

    protected function setUp(): void
    {
        $this->config = PdoConfig::forSqlite(':memory:')->setSubstringIndexMode(SubstringIndexMode::Trigram);
    }

    public function test_bootstrapping_applies_the_schema(): void
    {
        self::assertContains(
            'entries',
            $this->tableNames($this->connector()->bootstrap()),
        );
    }

    public function test_bootstrapping_records_the_substring_index_it_creates(): void
    {
        $pdo = $this->connector()->bootstrap();

        self::assertContains(
            'entry_attribute_trigrams',
            $this->tableNames($pdo),
        );
        self::assertSame(
            'trigram',
            $this->schema()->recordedSubstringIndex($pdo),
        );
    }

    public function test_bootstrapping_with_schema_setup_disabled_creates_nothing(): void
    {
        $this->config->setInitializeSchema(false);

        self::assertSame(
            [],
            $this->tableNames($this->connector()->bootstrap()),
        );
    }

    public function test_opening_a_connection_never_applies_the_schema(): void
    {
        self::assertSame(
            [],
            $this->tableNames($this->connector()->open()),
        );
    }

    public function test_an_opened_connection_fetches_rows_by_column_name_only(): void
    {
        $this->config->setPdoOptions([]);

        $statement = $this->connector()->open()->query('SELECT 1 AS one');
        self::assertNotFalse($statement);

        self::assertSame(
            ['one' => 1],
            $statement->fetch(),
        );
    }

    public function test_an_opened_connection_throws_on_a_failed_statement(): void
    {
        $this->config->setPdoOptions([PDO::ATTR_ERRMODE => PDO::ERRMODE_SILENT]);

        $this->expectException(PDOException::class);

        $this->connector()->open()->exec('NOT SQL');
    }

    private function connector(): PdoConnector
    {
        $errors = new PdoErrorFactory(PdoDriver::Sqlite);

        return new PdoConnector(
            $this->config,
            new PdoSchemaStartup(
                $this->schema(),
                new SubstringIndexChooser(
                    $this->config->getSubstringIndexMode(),
                    PdoDriver::Sqlite,
                    $this->config->getInitializeSchema(),
                    false,
                ),
                new SubstringIndexSelection(),
                $errors,
                $this->config->getInitializeSchema(),
            ),
            $errors,
            new SqliteHeapReading(),
        );
    }

    private function schema(): PdoSchema
    {
        return new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        );
    }
}
