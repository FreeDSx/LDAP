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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoDeferredLinkDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoEntryListDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoEntryReadDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoEntryWriteDialectTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoHashedDnKeyDialectTrait;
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
use function array_map;
use function array_merge;
use function array_multisort;
use function array_unique;
use function array_values;
use function count;
use function hash;
use function is_int;
use function is_string;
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
        queryDescendantIds as private snapshotDescendantIds;
    }
    use PdoHashedDnKeyDialectTrait;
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
        $keys = $this->inIndexOrder(
            $table,
            $keys,
        );
        $statements = [];
        $batches = [];

        foreach (array_chunk($keys, self::LOCK_BATCH_SIZE) as $chunk) {
            $count = count($chunk);
            $statements[$count] ??= $pdo->prepare(sprintf(
                'SELECT %s FROM %s FORCE INDEX (%s) WHERE %s FOR UPDATE',
                $table->keyColumn(),
                $table->value,
                $table->keyIndex(),
                $this->keyIsAmong(
                    $table,
                    $count,
                ),
            ));
            $statements[$count]->execute($chunk);
            $batches[] = $this->lockedKeys($statements[$count]);
        }

        return array_merge(...$batches);
    }

    /**
     * Reading only from the key's own index keeps the lock off the row itself.
     */
    public function lockRowForReference(
        PDO $pdo,
        LockableTable $table,
        string|int $key,
    ): bool {
        $isKey = $this->keyIsAmong(
            $table,
            1,
        );
        $shareLock = self::SHARE_LOCK;
        $statement = $pdo->prepare(<<<SQL
            SELECT 1
            FROM {$table->value}
            WHERE $isKey
            $shareLock
            SQL);
        $statement->execute([$key]);

        return $statement->fetch() !== false;
    }

    public function queryHoldSetting(): string
    {
        $shareLock = self::SHARE_LOCK;

        return <<<SQL
            SELECT value
            FROM ldap_storage_settings
            WHERE name = ?
            $shareLock
            SQL;
    }

    /**
     * Share-locks each target by its unique key, as the parent check does, so a delete cannot remove it before the link lands.
     */
    public function queryResolveDNs(int $count): string
    {
        $named = $this->dnIn(
            'lc_dn',
            $count,
        );
        $shareLock = self::SHARE_LOCK;

        return <<<SQL
            SELECT entry_id, lc_dn
            FROM entries FORCE INDEX (uq_lc_dn)
            WHERE $named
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
     * Only a locking read finds an entry another transaction added and committed after this one took its snapshot.
     */
    public function queryDescendantIds(DescendantScope $scope): string
    {
        return match ($scope) {
            DescendantScope::ParentLinks => $this->lockingSubtreeWalk(),
            DescendantScope::DnSuffix => $this->snapshotDescendantIds($scope) . ' ' . self::SHARE_LOCK,
        };
    }

    public function maxDnLength(): int
    {
        return Dn::MAX_LENGTH;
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

    /**
     * Without the hint a small table is read and locked whole.
     */
    protected function entriesByKey(): string
    {
        return 'entries FORCE INDEX (PRIMARY)';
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
     * Without the join order and the hints MariaDB reads and locks every entry for each level.
     */
    private function lockingSubtreeWalk(): string
    {
        $lock = self::SHARE_LOCK;

        return <<<SQL
            WITH RECURSIVE subtree AS (
                (
                    SELECT entry_id, {$this->dnKey('lc_dn')} AS dn_key
                    FROM entries FORCE INDEX (idx_lc_parent_dn)
                    WHERE {$this->dnIs('lc_parent_dn')}
                    $lock
                )
                UNION ALL
                (
                    SELECT e.entry_id, {$this->dnKey('e.lc_dn')}
                    FROM subtree s
                    STRAIGHT_JOIN entries e FORCE INDEX (idx_lc_parent_dn)
                        ON {$this->dnKey('e.lc_parent_dn')} = s.dn_key
                    $lock
                )
            )
            SELECT entry_id FROM subtree
        SQL;
    }

    /**
     * @param list<string|int> $keys
     *
     * @return list<string|int>
     */
    private function inIndexOrder(
        LockableTable $table,
        array $keys,
    ): array {
        $unique = array_values(array_unique($keys));
        $positions = $table === LockableTable::Entries
            ? array_map(
                static fn(string|int $key): string => hash(
                    'sha256',
                    (string) $key,
                ),
                $unique,
            )
            : $unique;
        array_multisort(
            $positions,
            SORT_STRING,
            $unique,
        );

        return $unique;
    }

    private function keyIsAmong(
        LockableTable $table,
        int $count,
    ): string {
        $column = $table->keyColumn();

        if ($table === LockableTable::Entries) {
            return $this->dnIn(
                $column,
                $count,
            );
        }
        $markers = SqlFilterUtility::markers($count);

        return "$column IN ($markers)";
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
