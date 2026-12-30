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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SqliteDialect;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\TrigramSubstringIndex;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use PDO;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\RecordingPdo;
use Tests\Support\FreeDSx\Ldap\Pdo\SqliteTableNamesTrait;

final class TrigramSubstringIndexTest extends TestCase
{
    use SqliteTableNamesTrait;

    private const ENTRY_ID = 42;

    private const NAMING_CONTEXT_ID = 7;

    /**
     * @var list<array{0: string, 1: array<array-key, mixed>}>
     */
    private array $executed = [];

    protected function setUp(): void
    {
        $this->executed = [];
    }

    public function test_maintain_deletes_then_inserts_the_trigram_rows_within_the_entrys_naming_context(): void
    {
        $this->maintain(['cn' => ['smith']]);

        self::assertStringContainsString(
            'DELETE FROM entry_attribute_trigrams',
            $this->executed[0][0],
        );
        self::assertSame(
            [self::ENTRY_ID],
            $this->executed[0][1],
        );
        self::assertStringContainsString(
            'INSERT INTO entry_attribute_trigrams (owner_entry_id, attr_name_lower, trigram, naming_context_id)',
            $this->executed[1][0],
        );
        self::assertSame(
            [
                self::ENTRY_ID, 'cn', 'smi', self::NAMING_CONTEXT_ID,
                self::ENTRY_ID, 'cn', 'mit', self::NAMING_CONTEXT_ID,
                self::ENTRY_ID, 'cn', 'ith', self::NAMING_CONTEXT_ID,
            ],
            $this->executed[1][1],
        );
    }

    public function test_maintain_only_deletes_when_no_indexed_values_exist(): void
    {
        $this->maintain(['uid' => ['smith']]);

        self::assertCount(
            1,
            $this->executed,
        );
        self::assertStringContainsString(
            'DELETE FROM entry_attribute_trigrams',
            $this->executed[0][0],
        );
    }

    public function test_write_new_inserts_trigrams_without_deleting_first(): void
    {
        $subject = new TrigramSubstringIndex(['cn']);
        $subject->writeNew(
            self::ENTRY_ID,
            self::NAMING_CONTEXT_ID,
            ['cn' => ['smith']],
            function (
                string $sql,
                array $params,
            ): void {
                $this->executed[] = [$sql, $params];
            },
        );

        self::assertCount(
            1,
            $this->executed,
        );
        self::assertStringContainsString(
            'INSERT INTO entry_attribute_trigrams (owner_entry_id, attr_name_lower, trigram, naming_context_id)',
            $this->executed[0][0],
        );
        self::assertSame(
            [
                self::ENTRY_ID, 'cn', 'smi', self::NAMING_CONTEXT_ID,
                self::ENTRY_ID, 'cn', 'mit', self::NAMING_CONTEXT_ID,
                self::ENTRY_ID, 'cn', 'ith', self::NAMING_CONTEXT_ID,
            ],
            $this->executed[0][1],
        );
    }

    public function test_write_new_runs_no_statements_when_no_indexed_values_exist(): void
    {
        $subject = new TrigramSubstringIndex(['cn']);
        $subject->writeNew(
            self::ENTRY_ID,
            self::NAMING_CONTEXT_ID,
            ['uid' => ['smith']],
            function (
                string $sql,
                array $params,
            ): void {
                $this->executed[] = [$sql, $params];
            },
        );

        self::assertSame(
            [],
            $this->executed,
        );
    }

    public function test_maintain_indexes_only_configured_attributes(): void
    {
        $this->maintain([
            'cn' => ['abc'],
            'description' => ['ignored'],
        ]);

        self::assertSame(
            [self::ENTRY_ID, 'cn', 'abc', self::NAMING_CONTEXT_ID],
            $this->executed[1][1],
        );
    }

    public function test_maintain_pools_distinct_trigrams_across_values(): void
    {
        $this->maintain(['cn' => ['smith', 'smithy']]);

        self::assertSame(
            [
                self::ENTRY_ID, 'cn', 'smi', self::NAMING_CONTEXT_ID,
                self::ENTRY_ID, 'cn', 'mit', self::NAMING_CONTEXT_ID,
                self::ENTRY_ID, 'cn', 'ith', self::NAMING_CONTEXT_ID,
                self::ENTRY_ID, 'cn', 'thy', self::NAMING_CONTEXT_ID,
            ],
            $this->executed[1][1],
        );
    }

    public function test_maintain_inserts_at_most_249_rows_a_statement(): void
    {
        $this->maintain(['cn' => array_map(
            static fn(int $i): string => sprintf(
                '%03d',
                $i,
            ),
            range(
                0,
                299,
            ),
        )]);

        self::assertSame(
            [
                249 * 4,
                51 * 4,
            ],
            [
                count($this->executed[1][1]),
                count($this->executed[2][1]),
            ],
        );
    }

    public function test_maintain_marks_a_value_the_trigrams_cannot_cover(): void
    {
        $this->maintain(['cn' => [str_repeat(
            'a',
            300,
        )]]);

        self::assertSame(
            [self::ENTRY_ID, 'cn', "\x01", self::NAMING_CONTEXT_ID],
            $this->executed[1][1],
            'A value past the indexed window must be marked, not indexed by its first 255 characters alone.',
        );
    }

    public function test_maintain_marks_a_value_that_is_not_utf8(): void
    {
        $this->maintain(['cn' => ["\xFF\xD8\xFF\xE0abc"]]);

        self::assertSame(
            [self::ENTRY_ID, 'cn', "\x01", self::NAMING_CONTEXT_ID],
            $this->executed[1][1],
        );
    }

    public function test_maintain_marks_an_attribute_holding_a_value_its_rule_cannot_prepare(): void
    {
        $this->maintain(['cn' => ['smith', null]]);

        self::assertSame(
            [self::ENTRY_ID, 'cn', "\x01", self::NAMING_CONTEXT_ID],
            $this->executed[1][1],
        );
    }

    public function test_build_substring_predicate_declines_an_unindexed_attribute(): void
    {
        self::assertNull(
            (new TrigramSubstringIndex(['cn']))->buildSubstringPredicate(
                'mail',
                ['smith'],
                null,
            ),
        );
    }

    public function test_build_substring_predicate_declines_when_no_fragment_yields_a_trigram(): void
    {
        self::assertNull(
            (new TrigramSubstringIndex(['cn']))->buildSubstringPredicate(
                'cn',
                ['ab'],
                null,
            ),
        );
    }

    public function test_one_distinct_trigram_reads_uncovered_values_in_the_same_context_without_grouping(): void
    {
        $result = (new TrigramSubstringIndex(['cn']))->buildSubstringPredicate(
            'cn',
            ['aaaa'],
            self::NAMING_CONTEXT_ID,
        );

        self::assertNotNull($result);
        self::assertStringContainsString(
            't.trigram IN (?, ?) AND t.naming_context_id = 7',
            $result->sql,
        );
        self::assertSame(
            ['cn', 'aaa', "\x01"],
            $result->params,
        );
        self::assertFalse($result->isExact);
        self::assertTrue($result->shape->readsWholeSets());
    }

    public function test_build_substring_predicate_narrows_by_trigrams(): void
    {
        $result = (new TrigramSubstringIndex(['cn']))->buildSubstringPredicate(
            'cn',
            ['smith'],
            null,
        );

        self::assertNotNull($result);
        self::assertStringContainsString(
            'entry_attribute_trigrams',
            $result->sql,
        );
        self::assertStringContainsString(
            'HAVING COUNT(DISTINCT t.trigram) = 3',
            $result->sql,
        );
        self::assertStringContainsString(
            'SELECT candidates.owner_entry_id FROM (',
            $result->sql,
        );
        self::assertStringContainsString(
            'UNION ALL',
            $result->sql,
        );
        self::assertStringNotContainsString(
            'naming_context_id',
            $result->sql,
        );
        self::assertFalse($result->isExact);
        self::assertTrue($result->shape->readsWholeSets());
        self::assertSame(
            ['cn', 'smi', 'mit', 'ith', 'cn', "\x01"],
            $result->params,
            'The predicate also admits whatever the trigrams could not cover, which it re-checks in PHP.',
        );
    }

    public function test_build_substring_predicate_within_a_context_reads_both_of_its_sets_there(): void
    {
        $index = new TrigramSubstringIndex(['cn']);
        $unscoped = $index->buildSubstringPredicate(
            'cn',
            ['smith'],
            null,
        );
        $scoped = $index->buildSubstringPredicate(
            'cn',
            ['smith'],
            self::NAMING_CONTEXT_ID,
        );

        self::assertNotNull($unscoped);
        self::assertNotNull($scoped);
        self::assertSame(
            [
                str_replace(
                    [
                        't.trigram IN (?, ?, ?)',
                        't.trigram = ?',
                    ],
                    [
                        't.trigram IN (?, ?, ?) AND t.naming_context_id = 7',
                        't.trigram = ? AND t.naming_context_id = 7',
                    ],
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

    public function test_schema_statements_load_the_trigram_schema(): void
    {
        $statements = (new TrigramSubstringIndex())->schemaStatements(new SqliteDialect());

        self::assertStringContainsString(
            'entry_attribute_trigrams',
            implode(
                "\n",
                $statements,
            ),
        );
    }

    public function test_it_records_itself_as_trigram(): void
    {
        self::assertSame(
            'trigram',
            (new TrigramSubstringIndex())->name(),
        );
    }

    public function test_detaching_it_runs_nothing_as_the_entry_writer_maintains_it(): void
    {
        self::assertSame(
            [],
            (new TrigramSubstringIndex())->detachStatements(),
        );
    }

    public function test_dropping_it_removes_its_table(): void
    {
        $pdo = $this->indexedSqlite();

        $this->runStatements(
            $pdo,
            (new TrigramSubstringIndex())->dropStatements(),
        );

        self::assertNotContains(
            'entry_attribute_trigrams',
            $this->tableNames($pdo),
        );
    }

    #[TestWith([1, 1])]
    #[TestWith([25_000, 3])]
    public function test_clearing_it_empties_its_table_in_batches(
        int $rows,
        int $deletes,
    ): void {
        $pdo = $this->indexedSqlite();
        $pdo->exec(<<<SQL
            INSERT INTO entry_attribute_trigrams (owner_entry_id, attr_name_lower, trigram, naming_context_id)
            WITH RECURSIVE numbers (n) AS (
                SELECT 0
                UNION ALL
                SELECT n + 1 FROM numbers WHERE n + 1 < {$rows}
            )
            SELECT n / 7 + 1, 'cn', 'smi', 1 FROM numbers
            SQL);

        (new TrigramSubstringIndex())->clear($pdo);

        $count = $pdo->query('SELECT COUNT(*) FROM entry_attribute_trigrams');
        self::assertNotFalse($count);
        self::assertSame(
            0,
            $count->fetchColumn(),
        );
        self::assertCount(
            $deletes,
            $pdo->runsMatching('DELETE FROM entry_attribute_trigrams'),
        );
    }

    private function indexedSqlite(): RecordingPdo
    {
        $pdo = new RecordingPdo('sqlite::memory:');
        $pdo->setAttribute(
            PDO::ATTR_ERRMODE,
            PDO::ERRMODE_EXCEPTION,
        );
        (new PdoSchema(
            new SqliteDialect(),
            new PdoErrorFactory(PdoDriver::Sqlite),
        ))->apply(
            $pdo,
            new TrigramSubstringIndex(),
        );

        return $pdo;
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

    /**
     * @param array<string, list<string|null>> $values
     */
    private function maintain(array $values): void
    {
        (new TrigramSubstringIndex(['cn']))->maintain(
            self::ENTRY_ID,
            self::NAMING_CONTEXT_ID,
            $values,
            function (
                string $sql,
                array $params,
            ): void {
                $this->executed[] = [$sql, $params];
            },
        );
    }
}
