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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\Fts5SubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\SubstringIndexMode;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;

final class Fts5SubstringIndexTest extends TestCase
{
    use ServerContainerTrait;

    public function test_build_substring_predicate_declines_an_unindexed_attribute(): void
    {
        self::assertNull(
            (new Fts5SubstringIndex(['cn']))->buildSubstringPredicate(
                'mail',
                ['smith'],
                null,
            ),
        );
    }

    public function test_build_substring_predicate_declines_fragments_shorter_than_three_chars(): void
    {
        self::assertNull(
            (new Fts5SubstringIndex(['cn']))->buildSubstringPredicate(
                'cn',
                ['ab'],
                null,
            ),
        );
    }

    public function test_build_substring_predicate_emits_an_fts_match(): void
    {
        $result = (new Fts5SubstringIndex(['cn']))->buildSubstringPredicate(
            'cn',
            ['smith', 'jones'],
            null,
        );

        self::assertNotNull($result);
        self::assertStringNotContainsString(
            'naming_context_id',
            $result->sql,
        );
        self::assertStringContainsString(
            'entry_attribute_fts MATCH ?',
            $result->sql,
        );
        self::assertFalse($result->isExact);
        self::assertTrue($result->shape->readsWholeSets());
        self::assertSame(
            ['cn', '"smith" AND "jones"'],
            $result->params,
        );
    }

    public function test_build_substring_predicate_within_a_context_scopes_only_the_join_back_to_the_values(): void
    {
        $index = new Fts5SubstringIndex(['cn']);
        $unscoped = $index->buildSubstringPredicate(
            'cn',
            ['smith'],
            null,
        );
        $scoped = $index->buildSubstringPredicate(
            'cn',
            ['smith'],
            7,
        );

        self::assertNotNull($unscoped);
        self::assertNotNull($scoped);
        self::assertSame(
            [
                str_replace(
                    'WHERE s.attr_name_lower = ?',
                    'WHERE s.naming_context_id = 7 AND s.attr_name_lower = ?',
                    $unscoped->sql,
                ),
                $unscoped->params,
            ],
            [
                $scoped->sql,
                $scoped->params,
            ],
        );
    }

    public function test_schema_statements_scope_the_triggers_to_the_indexed_attributes(): void
    {
        $statements = implode(
            "\n",
            (new Fts5SubstringIndex(['cn', 'sn']))->schemaStatements(new SqliteDialect()),
        );

        self::assertStringContainsString(
            "USING fts5(",
            $statements,
        );
        self::assertStringContainsString(
            "attr_name_lower IN ('cn', 'sn')",
            $statements,
        );
    }

    public function test_applying_the_schema_again_rescopes_the_triggers_to_the_indexed_attributes(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        $pdo = new PDO('sqlite::memory:');
        foreach ([['cn'], ['sn']] as $attributes) {
            $this->applyIndexing(
                $pdo,
                $attributes,
            );
        }

        $triggers = $pdo->query("SELECT sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name");
        self::assertNotFalse($triggers);
        $scopes = array_map(
            static fn(mixed $sql): bool => is_string($sql) && str_contains(
                $sql,
                "attr_name_lower IN ('sn')",
            ),
            $triggers->fetchAll(PDO::FETCH_COLUMN),
        );

        self::assertSame(
            [true, true],
            $scopes,
        );
    }

    public function test_a_value_reusing_the_rowid_of_one_left_in_the_index_replaces_it(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        $pdo = $this->sqlite();
        $this->applyIndexing(
            $pdo,
            ['cn', 'sn'],
        );
        $this->storeValue(
            $pdo,
            'sn',
            'goldsmith',
        );
        $this->applyIndexing(
            $pdo,
            ['cn'],
        );
        $pdo->exec('DELETE FROM entry_attribute_values');
        $this->storeValue(
            $pdo,
            'cn',
            'whitesmith',
        );

        self::assertSame(
            [
                ['whitesmith'],
                [],
            ],
            [
                $this->valuesMatching(
                    $pdo,
                    'white',
                ),
                $this->valuesMatching(
                    $pdo,
                    'gold',
                ),
            ],
        );
    }

    public function test_the_index_still_finds_every_value_after_a_vacuum(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        $pdo = $this->sqlite();
        $this->applyIndexing(
            $pdo,
            ['cn'],
        );
        foreach (['goldsmith', 'tinsmith', 'whitesmith'] as $value) {
            $this->storeValue(
                $pdo,
                'cn',
                $value,
            );
        }
        $pdo->exec("DELETE FROM entry_attribute_values WHERE value_original = 'goldsmith'");
        $pdo->exec('VACUUM');

        self::assertSame(
            ['tinsmith', 'whitesmith'],
            $this->valuesMatching(
                $pdo,
                'smith',
            ),
        );
    }

    public function test_infix_search_matches_substrings_precisely(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        $pdo = new PDO('sqlite::memory:');
        $index = new Fts5SubstringIndex();
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply(
            $pdo,
            $index,
        );

        // Auto resolves to FTS5 on a build that has it, which the skip above has already established.
        $container = KeyedNamingContexts::in(Container::forServer(
            TestServerOptions::forStorage(
                PdoConfig::forSqlite(':memory:')
                    ->setSubstringIndexMode(SubstringIndexMode::Auto),
            ),
            [PdoConnectionProviderInterface::class => new SharedPdoConnectionProvider(
                $pdo,
                fn(): PDO => $pdo,
            )],
        ));
        $writer = $container->get(WriteEntryInterface::class);

        $writer->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=blacksmith,dc=example,dc=com'),
            new Attribute('cn', 'blacksmith'),
        )));
        $writer->store(EntryFixture::withUuid(new Entry(
            new Dn('cn=scatter,dc=example,dc=com'),
            new Attribute('cn', 'smi mit ith'),
        )));

        $stream = $container->get(ListEntryInterface::class)->list(new StorageListOptions(
            scope: new ListScope(
                baseDn: new Dn('dc=example,dc=com'),
                subtree: true,
            ),
            filter: Filters::contains('cn', 'smith'),
        ));

        $entryDNs = [];
        foreach ($stream->entries() as $entry) {
            $entryDNs[] = $entry->getDn()->toString();
        }

        self::assertSame(
            ['cn=blacksmith,dc=example,dc=com'],
            $entryDNs,
        );
    }

    public function test_it_records_itself_as_fts5(): void
    {
        self::assertSame(
            'fts5',
            (new Fts5SubstringIndex())->name(),
        );
    }

    public function test_detaching_it_stops_indexing_new_values_and_keeps_what_it_holds(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        $pdo = $this->sqlite();
        $this->applyIndexing(
            $pdo,
            ['cn'],
        );
        $this->storeValue(
            $pdo,
            'cn',
            'goldsmith',
        );

        $this->runStatements(
            $pdo,
            (new Fts5SubstringIndex())->detachStatements(),
        );
        $this->storeValue(
            $pdo,
            'cn',
            'whitesmith',
        );

        self::assertSame(
            ['goldsmith'],
            $this->valuesMatching(
                $pdo,
                'smith',
            ),
        );
    }

    public function test_dropping_it_removes_its_table_and_triggers(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        $pdo = $this->sqlite();
        $this->applyIndexing(
            $pdo,
            ['cn'],
        );

        $this->runStatements(
            $pdo,
            (new Fts5SubstringIndex())->dropStatements(),
        );

        $objects = $pdo->query("SELECT name FROM sqlite_master WHERE name LIKE 'entry_attribute_fts%'");
        self::assertNotFalse($objects);
        self::assertSame(
            [],
            $objects->fetchAll(PDO::FETCH_COLUMN),
        );
    }

    public function test_clearing_it_empties_the_index(): void
    {
        if (!Fts5SubstringIndex::isSupported()) {
            self::markTestSkipped('This SQLite build lacks the FTS5 trigram tokenizer.');
        }

        $pdo = $this->sqlite();
        $this->applyIndexing(
            $pdo,
            ['cn'],
        );
        $this->storeValue(
            $pdo,
            'cn',
            'goldsmith',
        );

        $this->runStatements(
            $pdo,
            (new Fts5SubstringIndex())->clearStatements(),
        );

        self::assertSame(
            [],
            $this->valuesMatching(
                $pdo,
                'smith',
            ),
        );
    }

    /**
     * @param list<string> $statements
     */
    private function runStatements(
        PDO $pdo,
        array $statements,
    ): void {
        foreach ($statements as $statement) {
            $pdo->exec($statement);
        }
    }

    private function sqlite(): PDO
    {
        $pdo = new PDO('sqlite::memory:');
        $pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION,
        );

        return $pdo;
    }

    /**
     * @param list<string> $attributes
     */
    private function applyIndexing(
        PDO $pdo,
        array $attributes,
    ): void {
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply(
            $pdo,
            new Fts5SubstringIndex($attributes),
        );
    }

    private function storeValue(
        PDO $pdo,
        string $attribute,
        string $value,
    ): void {
        $statement = $pdo->prepare(<<<SQL
            INSERT INTO entry_attribute_values (owner_entry_id, attr_name_lower, value_lower, value_original, naming_context_id)
            VALUES (1, ?, ?, ?, 1)
            SQL);
        $statement->execute([
            $attribute,
            $value,
            $value,
        ]);
    }

    /**
     * @return list<mixed>
     */
    private function valuesMatching(
        PDO $pdo,
        string $fragment,
    ): array {
        $statement = $pdo->prepare(<<<SQL
            SELECT value_original FROM entry_attribute_values
            WHERE rowid IN (SELECT rowid FROM entry_attribute_fts WHERE entry_attribute_fts MATCH ?)
            ORDER BY value_original
            SQL);
        $statement->execute(['"' . $fragment . '"']);

        return array_values($statement->fetchAll(PDO::FETCH_COLUMN));
    }
}
