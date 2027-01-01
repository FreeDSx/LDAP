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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql\PdoDnKeyDialectTrait;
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
use PDO;
use PDOException;
use Throwable;

/**
 * SQLite-specific SQL for the PDO storage.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SqliteDialect implements PdoDialectInterface
{
    use PdoBacklinkReadDialectTrait;
    use PdoDeferredLinkDialectTrait;
    use PdoDnKeyDialectTrait;
    use PdoEntryListDialectTrait;
    use PdoEntryReadDialectTrait;
    use PdoEntryWriteDialectTrait;
    use PdoJournalDialectTrait;
    use PdoLinkReachDialectTrait;
    use PdoLinkReadDialectTrait;
    use PdoLinkWriteDialectTrait;
    use PdoNamingContextDialectTrait;
    use PdoPendingLinkDialectTrait;
    use PdoRowLockDialectTrait;
    use PdoSchemaTrait {
        applySchema as private applyEachStatement;
    }
    use PdoSidecarDialectTrait;
    use PdoTransactionDialectTrait;

    public const COMMIT = 'COMMIT';

    /**
     * Applies every statement in one transaction, hiding a half-applied schema from other connections.
     *
     * @param list<string> $statements
     */
    public function applySchema(
        PDO $pdo,
        array $statements,
    ): void {
        $this->beginTransaction($pdo);

        try {
            $this->applyEachStatement(
                $pdo,
                $statements,
            );
        } catch (Throwable $e) {
            $this->rollBack($pdo);

            throw $e;
        }

        $this->commit($pdo);
    }

    /**
     * `BEGIN IMMEDIATE` acquires the reserved lock up front so concurrent writers wait (honoring `busy_timeout`)
     * instead of racing, which returns SQLITE_BUSY immediately to avoid deadlock.
     */
    public function beginTransaction(PDO $pdo): void
    {
        $pdo->exec('BEGIN IMMEDIATE');
    }

    public function commit(PDO $pdo): void
    {
        $pdo->exec(self::COMMIT);
    }

    public function rollBack(PDO $pdo): void
    {
        $pdo->exec('ROLLBACK');
    }

    /**
     * PDO before 8.4 only knows transactions it began itself; a plain BEGIN succeeds only when none is open.
     */
    public function isOutsideTransaction(PDO $pdo): bool
    {
        try {
            $pdo->exec('BEGIN');
            $pdo->exec('ROLLBACK');
        } catch (PDOException) {
            return false;
        }

        return true;
    }

    public function maxDnLength(): ?int
    {
        return null;
    }

    public function sidecarByValue(bool $inNamingContext): string
    {
        return 'entry_attribute_values s';
    }

    /**
     * SQLite documents CROSS JOIN as the way to keep its left table the outer loop.
     */
    public function joinInOrder(): string
    {
        return 'CROSS JOIN';
    }

    public function limitsChildKeysFirst(int $limit): bool
    {
        return false;
    }

    public function perRowSubqueryHint(): string
    {
        return '';
    }

    public function readsSubqueriesWhole(): bool
    {
        return true;
    }

    public function filtersWholeContextByKey(): bool
    {
        return true;
    }

    public function sortedKeysQuery(
        string $baseSql,
        array $baseParams,
        array $sortKeys,
    ): SortedQuery {
        $terms = [];
        $sortParams = [];

        // RFC 2891 §2.2: NULL is the largest value, so missing entries sort last (ASC) or first (DESC). Native
        // NULLS ordering evaluates the correlated subquery once, so the base query needs no wrapping.
        foreach ($sortKeys as $sortKey) {
            $nulls = $sortKey->direction === 'ASC'
                ? 'NULLS LAST'
                : 'NULLS FIRST';
            $least = $this->leastSortValue(
                $sortKey,
                'entry_id',
            );
            $terms[] = "$least $sortKey->direction $nulls";
            $sortParams[] = $sortKey->attributeLower;
        }
        // A unique last term keeps tied rows in one order across the batches and pages that resume the sort.
        $terms[] = 'entry_id';

        return new SortedQuery(
            $baseSql . ' ORDER BY ' . implode(', ', $terms),
            array_merge(
                $baseParams,
                $sortParams,
            ),
        );
    }

    protected function castToInteger(string $expression): string
    {
        return "CAST($expression AS INTEGER)";
    }

    protected function schemaName(): string
    {
        return 'sqlite';
    }
}
