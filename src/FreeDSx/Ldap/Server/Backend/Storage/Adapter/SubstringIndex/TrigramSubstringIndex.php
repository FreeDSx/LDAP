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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoSchemaDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use PDO;
use PDOStatement;

/**
 * Portable substring index: a generic trigram table usable across every PDO dialect.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class TrigramSubstringIndex implements SubstringIndexInterface
{
    /**
     * Attributes indexed by default: the common name/identity attributes typically searched by substring.
     *
     * @var list<string>
     */
    public const DEFAULT_ATTRIBUTES = [
        'cn',
        'sn',
        'givenName',
        'displayName',
        'uid',
        'mail',
        'ou',
    ];

    private const SCHEMA_NAME = 'trigram';

    /**
     * Marks an attribute whose values the trigrams do not cover.
     */
    private const UNCOVERED = "\x01";

    /**
     * Rows per insert at four placeholders each, inside the 999 bound SQLite builds before 3.32 compile in.
     */
    private const ROWS_PER_STATEMENT = 249;

    private const DELETE_SQL = <<<SQL
        DELETE FROM entry_attribute_trigrams
        WHERE owner_entry_id = ?
        SQL;

    private const CLEAR_SQL = 'DELETE FROM entry_attribute_trigrams WHERE owner_entry_id > ?';

    /**
     * The entry a batch of rows to clear ends with.
     */
    private const CLEAR_END_SQL = <<<SQL
        SELECT owner_entry_id FROM entry_attribute_trigrams
        WHERE owner_entry_id > ?
        ORDER BY owner_entry_id
        LIMIT 1 OFFSET 10000
        SQL;

    private const DROP_SQL = 'DROP TABLE IF EXISTS entry_attribute_trigrams';

    private const INSERT_SQL = <<<SQL
        INSERT INTO entry_attribute_trigrams (owner_entry_id, attr_name_lower, trigram, naming_context_id)
        VALUES %s
        SQL;

    private const SINGLE_TRIGRAM_SQL = <<<SQL
        entry_id IN (
            SELECT t.owner_entry_id FROM entry_attribute_trigrams t
            WHERE t.attr_name_lower = ? AND t.trigram IN (?, ?)%s
        )
        SQL;

    /**
     * The derived table lets MySQL read the union once instead of probing it for every entry in scope.
     */
    private const MULTIPLE_TRIGRAMS_SQL = <<<SQL
        entry_id IN (
            SELECT candidates.owner_entry_id FROM (
                SELECT t.owner_entry_id FROM entry_attribute_trigrams t
                WHERE t.attr_name_lower = ? AND t.trigram IN (%s)%s
                GROUP BY t.owner_entry_id
                HAVING COUNT(DISTINCT t.trigram) = %d
                UNION ALL
                SELECT t.owner_entry_id FROM entry_attribute_trigrams t
                WHERE t.attr_name_lower = ? AND t.trigram = ?%s
            ) candidates
        )
        SQL;

    /**
     * @var array<string, true> Indexed attribute names, lowercased.
     */
    private readonly array $attributes;

    /**
     * @param list<string> $attributes
     */
    public function __construct(array $attributes = self::DEFAULT_ATTRIBUTES)
    {
        $set = [];

        foreach ($attributes as $attribute) {
            $set[strtolower($attribute)] = true;
        }

        $this->attributes = $set;
    }

    public function name(): string
    {
        return self::SCHEMA_NAME;
    }

    public function schemaStatements(PdoSchemaDialectInterface $dialect): array
    {
        return $dialect->schemaStatementsNamed(self::SCHEMA_NAME);
    }

    /**
     * None, since only the entry writer maintains the trigrams and nothing runs on its own once another index is in use.
     */
    public function detachStatements(): array
    {
        return [];
    }

    public function dropStatements(): array
    {
        return [self::DROP_SQL];
    }

    /**
     * A single statement over a large index can outlast the read timeout.
     */
    public function clear(PDO $pdo): void
    {
        $end = $pdo->prepare(self::CLEAR_END_SQL);
        $delete = $pdo->prepare(self::CLEAR_SQL . ' AND owner_entry_id <= ?');
        $after = 0;

        while (true) {
            $last = $this->endOfBatch(
                $end,
                $after,
            );
            if ($last === null) {
                break;
            }
            $delete->execute([
                $after,
                $last,
            ]);
            $after = $last;
        }

        $pdo->prepare(self::CLEAR_SQL)->execute([$after]);
    }

    public function indexes(string $attributeLower): bool
    {
        return isset($this->attributes[$attributeLower]);
    }

    /**
     * Trigrams live in a table of their own, so the sidecar's copy of the value is never read.
     */
    public function readsOriginalValue(string $attributeLower): bool
    {
        return false;
    }

    public function maintain(
        int $entryId,
        int $namingContextId,
        array $values,
        callable $execute,
    ): void {
        $execute(
            self::DELETE_SQL,
            [$entryId],
        );

        $this->writeNew(
            $entryId,
            $namingContextId,
            $values,
            $execute,
        );
    }

    public function writeNew(
        int $entryId,
        int $namingContextId,
        array $values,
        callable $execute,
    ): void {
        $rows = $this->rowsFor(
            $entryId,
            $namingContextId,
            $values,
        );

        if ($rows === []) {
            return;
        }

        foreach (array_chunk($rows, self::ROWS_PER_STATEMENT) as $chunk) {
            $execute(
                sprintf(
                    self::INSERT_SQL,
                    $this->placeholders(count($chunk)),
                ),
                $this->flatten($chunk),
            );
        }
    }

    public function buildSubstringPredicate(
        string $attributeLower,
        array $fragments,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        if (!isset($this->attributes[$attributeLower])) {
            return null;
        }

        $trigrams = [];
        foreach ($fragments as $fragment) {
            foreach (Trigrams::of($fragment) as $trigram) {
                $trigrams[] = $trigram;
            }
        }
        $trigrams = array_values(array_unique($trigrams));

        if ($trigrams === []) {
            return null;
        }

        return self::predicateFor(
            $attributeLower,
            $trigrams,
            $namingContextId === null ? '' : " AND t.naming_context_id = $namingContextId",
        );
    }

    private function endOfBatch(
        PDOStatement $end,
        int $after,
    ): ?int {
        $end->execute([$after]);
        $last = $end->fetchColumn();
        $end->closeCursor();

        return is_numeric($last)
            ? (int) $last
            : null;
    }

    /**
     * The values when the trigrams cover every one of them, or null when none can be trusted to narrow.
     *
     * @param list<string|null> $values
     *
     * @return list<string>|null
     */
    private function covered(array $values): ?array
    {
        $covered = [];

        foreach ($values as $value) {
            if ($value === null || !Trigrams::covers($value)) {
                return null;
            }
            $covered[] = $value;
        }

        return $covered;
    }

    /**
     * @param array<string, list<string|null>> $values
     *
     * @return list<array{0: int, 1: string, 2: string, 3: int}>
     */
    private function rowsFor(
        int $entryId,
        int $namingContextId,
        array $values,
    ): array {
        $rows = [];

        foreach ($values as $attrLower => $prepared) {
            if (!isset($this->attributes[$attrLower])) {
                continue;
            }

            $covered = $this->covered($prepared);

            // A value the trigrams do not cover would otherwise be excluded by a predicate meant only to narrow.
            // The entry is then a candidate for every filter on this attribute, including for its shorter values.
            if ($covered === null) {
                $rows[] = [$entryId, $attrLower, self::UNCOVERED, $namingContextId];

                continue;
            }

            $trigrams = [];
            foreach ($covered as $value) {
                foreach (Trigrams::of($value) as $trigram) {
                    $trigrams[] = $trigram;
                }
            }

            foreach (array_unique($trigrams) as $trigram) {
                $rows[] = [$entryId, $attrLower, $trigram, $namingContextId];
            }
        }

        return $rows;
    }

    private function placeholders(int $count): string
    {
        return SqlFilterUtility::markers(
            $count,
            '(?, ?, ?, ?)',
        );
    }

    /**
     * @param list<array{0: int, 1: string, 2: string, 3: int}> $rows
     *
     * @return list<string|int>
     */
    private function flatten(array $rows): array
    {
        $params = [];

        foreach ($rows as $row) {
            $params[] = $row[0];
            $params[] = $row[1];
            $params[] = $row[2];
            $params[] = $row[3];
        }

        return $params;
    }

    /**
     * @param non-empty-list<string> $trigrams
     */
    private static function predicateFor(
        string $attribute,
        array $trigrams,
        string $namingContext,
    ): SqlFilterResult {
        $count = count($trigrams);
        if ($count === 1) {
            return new SqlFilterResult(
                sprintf(
                    self::SINGLE_TRIGRAM_SQL,
                    $namingContext,
                ),
                [$attribute, $trigrams[0], self::UNCOVERED],
                isExact: false,
                shape: FilterShape::uncounted(),
            );
        }

        return new SqlFilterResult(
            sprintf(
                self::MULTIPLE_TRIGRAMS_SQL,
                SqlFilterUtility::markers($count),
                $namingContext,
                $count,
                $namingContext,
            ),
            [$attribute, ...$trigrams, $attribute, self::UNCOVERED],
            isExact: false,
            shape: FilterShape::uncounted(),
        );
    }
}
