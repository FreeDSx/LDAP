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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\MysqlDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\NoSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\TrigramSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnsupportedSchemaVersionException;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\SqliteTableNamesTrait;
use Tests\Support\FreeDSx\Ldap\Pdo\DriverFailure;

final class PdoSchemaTest extends TestCase
{
    use SqliteTableNamesTrait;

    private const BASELINE_TABLES = [
        'entries',
        'entry_attribute_links',
        'entry_attribute_values',
        'entry_link_deferred',
        'entry_link_pending',
        'ldap_change_journal',
        'ldap_change_journal_floor',
        'ldap_change_journal_seq',
        'ldap_replica_pwpolicy_state',
        'ldap_replica_sync_position',
        'ldap_schema_version',
        'ldap_storage_settings',
        'naming_contexts',
    ];

    private PDO $pdo;

    private PdoSchema $subject;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');
        $this->subject = new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        );
    }

    public function test_applying_creates_the_baseline_tables(): void
    {
        $this->subject->apply($this->pdo);

        self::assertSame(
            self::BASELINE_TABLES,
            $this->tableNames($this->pdo),
        );
    }

    public function test_applying_to_a_database_that_has_the_schema_changes_nothing(): void
    {
        $this->subject->apply($this->pdo);
        $this->subject->apply($this->pdo);

        self::assertSame(
            self::BASELINE_TABLES,
            $this->tableNames($this->pdo),
        );
        self::assertSame(
            1,
            $this->intQuery('SELECT COUNT(*) FROM ldap_schema_version'),
        );
    }

    public function test_applying_stamps_the_current_version(): void
    {
        $this->subject->apply($this->pdo);

        self::assertSame(
            PdoSchema::VERSION,
            $this->intQuery('SELECT version FROM ldap_schema_version WHERE id = 1'),
        );
    }

    public function test_a_database_newer_than_this_build_is_refused(): void
    {
        $this->subject->apply($this->pdo);
        $this->pdo->exec(sprintf(
            'UPDATE ldap_schema_version SET version = %d WHERE id = 1',
            PdoSchema::VERSION + 1,
        ));

        $this->expectException(UnsupportedSchemaVersionException::class);

        $this->subject->assertCompatible($this->pdo);
    }

    public function test_a_database_at_the_current_version_is_accepted(): void
    {
        $this->subject->apply($this->pdo);

        $this->subject->assertCompatible($this->pdo);

        self::assertSame(
            PdoSchema::VERSION,
            $this->intQuery('SELECT version FROM ldap_schema_version WHERE id = 1'),
        );
    }

    public function test_a_database_without_a_stamped_version_is_accepted(): void
    {
        $this->subject->apply($this->pdo);
        $this->pdo->exec('DELETE FROM ldap_schema_version');

        $this->subject->assertCompatible($this->pdo);

        self::assertSame(
            0,
            $this->intQuery('SELECT COUNT(*) FROM ldap_schema_version'),
        );
    }

    public function test_memory_exhaustion_during_version_check_is_not_mistaken_for_an_unstamped_database(): void
    {
        $failure = DriverFailure::of(7);
        $pdo = $this->createMock(PDO::class);
        $pdo->method('query')->willThrowException($failure);

        $this->expectExceptionObject($failure);

        $this->subject->assertCompatible($pdo);
    }

    public function test_applying_with_a_substring_index_creates_its_table(): void
    {
        $this->subject->apply(
            $this->pdo,
            new TrigramSubstringIndex(),
        );

        self::assertContains(
            'entry_attribute_trigrams',
            $this->tableNames($this->pdo),
        );
    }

    public function test_applying_with_retirements_removes_what_another_substring_index_left(): void
    {
        $trigram = new TrigramSubstringIndex();
        $this->subject->apply(
            $this->pdo,
            $trigram,
        );

        $this->subject->apply(
            $this->pdo,
            new NoSubstringIndex(),
            $trigram->dropStatements(),
        );

        self::assertSame(
            self::BASELINE_TABLES,
            $this->tableNames($this->pdo),
        );
    }

    public function test_a_database_without_the_settings_table_records_no_substring_index(): void
    {
        self::assertNull($this->subject->recordedSubstringIndex($this->pdo));
    }

    public function test_a_new_database_records_no_substring_index(): void
    {
        $this->subject->apply($this->pdo);

        self::assertNull($this->subject->recordedSubstringIndex($this->pdo));
    }

    public function test_recording_a_substring_index_replaces_the_previous_record(): void
    {
        $this->subject->apply($this->pdo);
        $this->subject->recordSubstringIndex(
            $this->pdo,
            new TrigramSubstringIndex(),
        );

        $this->subject->recordSubstringIndex(
            $this->pdo,
            new NoSubstringIndex(),
        );

        self::assertSame(
            'none',
            $this->subject->recordedSubstringIndex($this->pdo),
        );
    }

    public function test_the_trigram_index_seeks_an_attributes_trigram_within_a_naming_context(): void
    {
        $this->subject->apply(
            $this->pdo,
            new TrigramSubstringIndex(),
        );

        $columns = $this->pdo->query('PRAGMA index_info(idx_trgm_attr)');
        self::assertNotFalse($columns);

        self::assertSame(
            [
                'attr_name_lower',
                'trigram',
                'naming_context_id',
                'owner_entry_id',
            ],
            array_column(
                $columns->fetchAll(PDO::FETCH_ASSOC),
                'name',
            ),
        );
    }

    public function test_the_ddl_without_a_substring_index_is_the_dialect_baseline_recording_none(): void
    {
        $dialect = new SqliteDialect();

        self::assertSame(
            rtrim($dialect->schemaSql())
                . "\n\nINSERT INTO ldap_storage_settings (name, value) SELECT 'substring_index', 'none' "
                . "WHERE NOT EXISTS (SELECT 1 FROM ldap_storage_settings WHERE name = 'substring_index');\n",
            (new PdoSchema(
                $dialect,
                new PdoErrorFactory(PdoDriver::Sqlite),
            ))->ddl(),
        );
    }

    public function test_the_mysql_ddl_is_the_mysql_baseline(): void
    {
        $ddl = (new PdoSchema(
            new MysqlDialect(),
            new PdoErrorFactory(PdoDriver::Mysql),
        ))->ddl();

        self::assertStringContainsString(
            'CREATE TABLE IF NOT EXISTS entries',
            $ddl,
        );
        self::assertStringContainsString(
            'ENGINE=InnoDB',
            $ddl,
        );
    }

    public function test_the_ddl_includes_the_substring_index_tables(): void
    {
        $ddl = $this->subject->ddl(new TrigramSubstringIndex());

        self::assertStringContainsString(
            'entry_attribute_trigrams',
            $ddl,
        );
    }

    public function test_running_the_exported_ddl_creates_the_tables_applying_would(): void
    {
        $applied = new PDO('sqlite::memory:');
        $this->subject->apply(
            $applied,
            new TrigramSubstringIndex(),
        );

        $this->pdo->exec($this->subject->ddl(new TrigramSubstringIndex()));

        self::assertSame(
            $this->tableNames($applied),
            $this->tableNames($this->pdo),
        );
    }

    public function test_running_the_exported_ddl_records_its_substring_index(): void
    {
        $this->pdo->exec($this->subject->ddl(new TrigramSubstringIndex()));

        self::assertSame(
            'trigram',
            $this->subject->recordedSubstringIndex($this->pdo),
        );
    }

    public function test_running_the_exported_ddl_keeps_the_substring_index_a_database_records(): void
    {
        $this->subject->apply(
            $this->pdo,
            new TrigramSubstringIndex(),
        );
        $this->subject->recordSubstringIndex(
            $this->pdo,
            new TrigramSubstringIndex(),
        );

        $this->pdo->exec($this->subject->ddl());

        self::assertSame(
            'trigram',
            $this->subject->recordedSubstringIndex($this->pdo),
        );
    }

    private function intQuery(string $sql): int
    {
        $statement = $this->pdo->query($sql);
        self::assertNotFalse($statement);

        $value = $statement->fetchColumn();
        self::assertIsNumeric($value);

        return (int) $value;
    }
}
