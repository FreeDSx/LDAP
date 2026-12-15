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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchemaStartup;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\NoSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexChooser;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexSelection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\TrigramSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnsupportedSchemaVersionException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\UnusableSubstringIndexException;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\SqliteTableNamesTrait;

final class PdoSchemaStartupTest extends TestCase
{
    use SqliteTableNamesTrait;

    private PDO $pdo;

    private PdoSchema $schema;

    private SubstringIndexSelection $selection;

    protected function setUp(): void
    {
        $this->pdo = new PDO('sqlite::memory:');
        $this->pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION,
        );
        $this->schema = new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        );
        $this->selection = new SubstringIndexSelection();
    }

    public function test_a_new_database_gets_the_configured_index_created_and_recorded(): void
    {
        $this->startup(SubstringIndexMode::Trigram)->prepare($this->pdo);

        self::assertContains(
            'entry_attribute_trigrams',
            $this->tableNames($this->pdo),
        );
        self::assertSame(
            'trigram',
            $this->schema->recordedSubstringIndex($this->pdo),
        );
        self::assertSame(
            'trigram',
            $this->selection->index()->name(),
        );
    }

    public function test_a_start_drops_what_another_index_left_behind(): void
    {
        $this->schema->apply(
            $this->pdo,
            new TrigramSubstringIndex(),
        );
        $this->schema->recordSubstringIndex(
            $this->pdo,
            new NoSubstringIndex(),
        );

        $this->startup(SubstringIndexMode::Auto)->prepare($this->pdo);

        self::assertNotContains(
            'entry_attribute_trigrams',
            $this->tableNames($this->pdo),
        );
        self::assertSame(
            'none',
            $this->selection->index()->name(),
        );
    }

    public function test_a_switch_creates_the_new_index_and_leaves_the_record_and_the_old_index_to_the_rebuild(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }
        $this->schema->apply(
            $this->pdo,
            new Fts5SubstringIndex(),
        );
        $this->schema->recordSubstringIndex(
            $this->pdo,
            new Fts5SubstringIndex(),
        );
        $this->selection->allowSwitch();

        $this->startup(SubstringIndexMode::Trigram)->prepare($this->pdo);

        self::assertSame(
            [
                'tables' => ['entry_attribute_fts', 'entry_attribute_trigrams'],
                'triggers' => [],
                'recorded' => 'fts5',
                'selected' => 'trigram',
            ],
            [
                'tables' => array_values(array_intersect(
                    $this->tableNames($this->pdo),
                    ['entry_attribute_fts', 'entry_attribute_trigrams'],
                )),
                'triggers' => $this->triggerNames(),
                'recorded' => $this->schema->recordedSubstringIndex($this->pdo),
                'selected' => $this->selection->index()->name(),
            ],
        );
    }

    public function test_a_database_holding_entries_without_a_record_is_refused(): void
    {
        $this->schema->apply($this->pdo);
        $this->pdo->exec("INSERT INTO naming_contexts (lc_suffix, suffix) VALUES ('dc=example,dc=com', 'dc=example,dc=com')");
        $this->pdo->exec(
            'INSERT INTO entries (entry_id, entry_uuid, lc_dn, dn, lc_parent_dn, naming_context_id, attributes) '
            . "VALUES (1, '00000000-0000-0000-0000-000000000001', 'dc=example,dc=com', 'dc=example,dc=com', '', 1, '{}')",
        );

        $this->expectException(UnusableSubstringIndexException::class);

        $this->startup(SubstringIndexMode::Trigram)->prepare($this->pdo);
    }

    public function test_a_database_newer_than_this_build_is_refused_before_anything_is_dropped(): void
    {
        $this->schema->apply(
            $this->pdo,
            new TrigramSubstringIndex(),
        );
        $this->pdo->exec(sprintf(
            'UPDATE ldap_schema_version SET version = %d',
            PdoSchema::VERSION + 1,
        ));

        try {
            $this->startup(SubstringIndexMode::None)->prepare($this->pdo);
            self::fail('A newer database should be refused.');
        } catch (UnsupportedSchemaVersionException) {
        }

        self::assertContains(
            'entry_attribute_trigrams',
            $this->tableNames($this->pdo),
        );
    }

    public function test_without_schema_initialization_nothing_is_created_or_recorded(): void
    {
        $this->startup(
            SubstringIndexMode::Trigram,
            false,
        )->prepare($this->pdo);

        self::assertSame(
            [[], 'trigram'],
            [
                $this->tableNames($this->pdo),
                $this->selection->index()->name(),
            ],
        );
    }

    private function startup(
        SubstringIndexMode $mode,
        bool $initializesSchema = true,
    ): PdoSchemaStartup {
        return new PdoSchemaStartup(
            $this->schema,
            new SubstringIndexChooser(
                $mode,
                PdoDriver::Sqlite,
                $initializesSchema,
                Fts5SubstringIndex::isSupported(),
            ),
            $this->selection,
            new PdoErrorFactory(PdoDriver::Sqlite),
            $initializesSchema,
        );
    }

    /**
     * @return list<mixed>
     */
    private function triggerNames(): array
    {
        $statement = $this->pdo->query("SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name");
        self::assertNotFalse($statement);

        return array_values($statement->fetchAll(PDO::FETCH_COLUMN));
    }
}
