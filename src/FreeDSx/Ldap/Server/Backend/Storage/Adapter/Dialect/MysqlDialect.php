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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoDeferredLinkDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoEntryListDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoEntryReadDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoEntryWriteDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoJournalDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoBacklinkReadDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoLinkReachDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoLinkReadDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoLinkWriteDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoNamingContextDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoPendingLinkDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoRowLockDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoSchemaTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoSidecarDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoTransactionDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use PDO;
use PDOStatement;

use function array_chunk;
use function array_merge;
use function array_unique;
use function array_values;
use function count;
use function is_int;
use function is_string;
use function sort;
use function sprintf;

/**
 * MySQL/MariaDB SQL for the PDO storage; requires MySQL 8.0+ or MariaDB 10.6+.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class MysqlDialect implements PdoDialectInterface
{
    use PdoBacklinkReadDialectTrait;
    use PdoDeferredLinkDialectTrait;
    use PdoEntryListDialectTrait;
    use PdoEntryReadDialectTrait;
    use PdoEntryWriteDialectTrait {
        queryRenameDescendants as private filteredRenameDescendants;
    }
    use PdoJournalDialectTrait;
    use PdoLinkReachDialectTrait;
    use PdoLinkReadDialectTrait;
    use PdoLinkWriteDialectTrait;
    use PdoNamingContextDialectTrait;
    use PdoPendingLinkDialectTrait {
        queryAnyPending as private snapshotAnyPending;
    }
    use PdoRowLockDialectTrait;
    use PdoSchemaTrait;
    use PdoSidecarDialectTrait;
    use PdoTransactionDialectTrait;

    /**
     * Values per locking read.
     */
    private const LOCK_BATCH_SIZE = 500;

    /**
     * Small batches can stop early on the primary key without joining the entries a second time.
     */
    private const MIN_CHILD_KEY_BATCH = 100;

    /**
     * MariaDB has no FOR SHARE, and both servers take this older spelling as the same shared row lock.
     */
    private const SHARE_LOCK = 'LOCK IN SHARE MODE';

    /**
     * Sorted and taken through the key's own index, so overlapping batches always lock in the same order.
     *
     * @param list<string|int> $keys
     *
     * @return list<string|int>
     */
    public function lockRowForWrite(
        PDO $pdo,
        LockableTable $table,
        array $keys,
    ): array {
        $keys = array_values(array_unique($keys));
        sort(
            $keys,
            SORT_STRING,
        );
        $statements = [];
        $batches = [];

        foreach (array_chunk($keys, self::LOCK_BATCH_SIZE) as $chunk) {
            $count = count($chunk);
            $statements[$count] ??= $pdo->prepare(sprintf(
                'SELECT %s FROM %s FORCE INDEX (%s) WHERE %s IN (%s) FOR UPDATE',
                $table->keyColumn(),
                $table->value,
                $table->keyIndex(),
                $table->keyColumn(),
                SqlFilterUtility::markers($count),
            ));
            $statements[$count]->execute($chunk);
            $batches[] = $this->lockedKeys($statements[$count]);
        }

        return array_merge(...$batches);
    }

    public function lockRowForReference(
        PDO $pdo,
        LockableTable $table,
        string|int $key,
    ): bool {
        $keyColumn = $table->keyColumn();
        $shareLock = self::SHARE_LOCK;
        $statement = $pdo->prepare(<<<SQL
            SELECT $keyColumn
            FROM {$table->value}
            WHERE $keyColumn = ?
            $shareLock
            SQL);
        $statement->execute([$key]);

        return $statement->fetch() !== false;
    }

    /**
     * Share-locks each target by its unique key, as the parent check does, so a delete cannot remove it before the link lands.
     */
    public function queryResolveDns(int $count): string
    {
        $markers = SqlFilterUtility::markers($count);
        $shareLock = self::SHARE_LOCK;

        return <<<SQL
            SELECT entry_id, lc_dn
            FROM entries FORCE INDEX (uq_lc_dn)
            WHERE lc_dn IN ($markers)
            $shareLock
        SQL;
    }

    /**
     * Only a locking read sees a value another transaction parked and committed after this one took its snapshot.
     */
    public function queryAnyPending(bool $byDn): string
    {
        $anyPending = $this->snapshotAnyPending($byDn);
        $shareLock = self::SHARE_LOCK;

        return <<<SQL
            $anyPending
            $shareLock
        SQL;
    }

    /**
     * MySQL spells the leave-an-existing-row-untouched insert as INSERT IGNORE rather than ON CONFLICT.
     */
    public function queryInsertNamingContext(): string
    {
        return <<<SQL
            INSERT IGNORE INTO naming_contexts (lc_suffix, suffix)
            VALUES (?, ?)
        SQL;
    }

    /**
     * Reads the walk first into a materialized set of new DNs, as a filtered update locks every entry it checks and a
     * multi-table one orders no assignment.
     */
    public function queryRenameDescendants(DescendantScope $scope): string
    {
        if ($scope === DescendantScope::DnSuffix) {
            return $this->filteredRenameDescendants($scope);
        }
        [$stored, $canonical, $parent] = $this->renamedDescendantDns();
        $walk = $this->subtreeWalk();

        return <<<SQL
            UPDATE /*+ NO_MERGE(renamed) */ (
                SELECT moved.entry_id,
                    $stored AS dn,
                    $canonical AS lc_dn,
                    $parent AS lc_parent_dn
                FROM ($walk) moved
                JOIN entries ON entries.entry_id = moved.entry_id
            ) renamed
            STRAIGHT_JOIN entries e ON e.entry_id = renamed.entry_id
            SET e.dn = renamed.dn,
                e.lc_dn = renamed.lc_dn,
                e.lc_parent_dn = renamed.lc_parent_dn
        SQL;
    }

    /**
     * What the DN columns hold, which is InnoDB's own ceiling for the unique key over one of them.
     */
    public function maxDnLength(): int
    {
        return 3072;
    }

    /**
     * For small limits MySQL's statistics otherwise favour another index read in key order, far past the matches.
     */
    public function sidecarByValue(bool $inNamingContext): string
    {
        return $inNamingContext
            ? 'entry_attribute_values s FORCE INDEX (idx_eav_nc_value)'
            : 'entry_attribute_values s FORCE INDEX (idx_eav_attr_value)';
    }

    public function joinInOrder(): string
    {
        return 'STRAIGHT_JOIN';
    }

    public function limitsChildKeysFirst(int $limit): bool
    {
        return $limit >= self::MIN_CHILD_KEY_BATCH;
    }

    /**
     * Turned into a semijoin, a broad subquery is read whole and sorted rather than checked per row in key order.
     */
    public function perRowSubqueryHint(): string
    {
        return '/*+ NO_SEMIJOIN() */ ';
    }

    /**
     * Its semijoin plans already check a filter's subqueries per row in key order.
     */
    public function readsSubqueriesWhole(): bool
    {
        return false;
    }

    /**
     * Without the DN check MariaDB drives off the covering context key index, probing the filter's set row by row.
     */
    public function filtersWholeContextByKey(): bool
    {
        return false;
    }

    protected function byteLength(string $column): string
    {
        return "LENGTH($column)";
    }

    protected function charLength(string $column): string
    {
        return "CHAR_LENGTH($column)";
    }

    /**
     * The DN columns are binary, where CHAR_LENGTH and SUBSTR would count bytes rather than the characters PHP passes.
     */
    protected function textOf(string $column): string
    {
        return "CONVERT($column USING utf8mb4)";
    }

    protected function concat(
        string $left,
        string $right,
    ): string {
        return "CONCAT($left, $right)";
    }

    protected function castToInteger(string $expression): string
    {
        return "CAST($expression AS DECIMAL(65,0))";
    }

    /**
     * MySQL collations fold case or ignore trailing spaces, where a binary cast compares every byte.
     */
    protected function bytesOf(string $expression): string
    {
        return "CAST($expression AS BINARY)";
    }

    protected function schemaName(): string
    {
        return 'mysql';
    }

    /**
     * @return list<string|int>
     */
    private function lockedKeys(PDOStatement $statement): array
    {
        $keys = [];

        foreach ($statement->fetchAll(PDO::FETCH_COLUMN) as $key) {
            if (is_string($key) || is_int($key)) {
                $keys[] = $key;
            }
        }

        return $keys;
    }
}
