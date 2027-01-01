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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Sql;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;

/**
 * Cross-platform entry write SQL shared by every PdoEntryWriteDialectInterface implementation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoEntryWriteDialectTrait
{
    public function queryInsert(): string
    {
        return <<<SQL
            INSERT INTO entries (entry_uuid, lc_dn, dn, lc_parent_dn, naming_context_id, attributes)
            VALUES (?, ?, ?, ?, ?, ?)
        SQL;
    }

    public function queryUpdate(): string
    {
        return <<<SQL
            UPDATE entries
            SET dn = ?,
                lc_parent_dn = ?,
                naming_context_id = ?,
                attributes = ?
            WHERE {$this->dnIs('lc_dn')}
        SQL;
    }

    public function queryEntryId(): string
    {
        return <<<SQL
            SELECT entry_id
            FROM entries
            WHERE {$this->dnIs('lc_dn')}
        SQL;
    }

    public function queryUpdateAttributes(): string
    {
        return <<<SQL
            UPDATE entries
            SET attributes = ?
            WHERE entry_id = ?
        SQL;
    }

    public function queryEntryUuid(): string
    {
        return <<<SQL
            SELECT entry_uuid
            FROM entries
            WHERE {$this->dnIs('lc_dn')}
        SQL;
    }

    public function queryRenameEntry(): string
    {
        return <<<SQL
            UPDATE entries
            SET dn = ?,
                lc_dn = ?,
                lc_parent_dn = ?
            WHERE {$this->dnIs('lc_dn')}
        SQL;
    }

    public function queryDescendantIds(DescendantScope $scope): string
    {
        return match ($scope) {
            DescendantScope::ParentLinks => $this->subtreeWalk(),
            DescendantScope::DnSuffix => "SELECT entry_id FROM entries WHERE {$this->descendantCondition($scope)}",
        };
    }

    /**
     * The stored DN is assigned first, because MySQL evaluates each assignment against the preceding ones.
     */
    public function queryRenameIn(int $count): string
    {
        [$stored, $canonical, $parent] = $this->renamedDescendantDNs();
        $entries = $this->entriesByKey();
        $markers = SqlFilterUtility::markers($count);

        return <<<SQL
            UPDATE $entries
            SET dn = $stored,
                lc_dn = $canonical,
                lc_parent_dn = $parent
            WHERE entry_id IN ($markers)
        SQL;
    }

    public function queryDescendantExceedsDnLength(DescendantScope $scope): string
    {
        $descendants = $this->descendantCondition($scope);
        $storedBytes = $this->byteLength('dn');
        $canonicalBytes = $this->byteLength('lc_dn');

        return <<<SQL
            SELECT 1
            FROM entries
            WHERE $descendants
                AND ($storedBytes > ? OR $canonicalBytes > ?)
            LIMIT 1
        SQL;
    }

    public function queryDelete(): string
    {
        return <<<SQL
            DELETE FROM entries
            WHERE {$this->dnIs('lc_dn')}
        SQL;
    }

    public function queryDeleteIn(int $count): string
    {
        $named = $this->dnIn(
            'lc_dn',
            $count,
        );

        return <<<SQL
            DELETE FROM entries
            WHERE $named
        SQL;
    }

    /**
     * A descendant's stored, canonical and parent DN under its new base, each computed from its current row.
     *
     * @return array{string, string, string}
     */
    protected function renamedDescendantDNs(): array
    {
        $storedDn = $this->textOf('dn');
        $carriesSuffix = $this->binaryCompare(
            "SUBSTR($storedDn, " . $this->charLength($storedDn) . ' - ? + 1)',
            '?',
        );
        $stored = $this->replaceDnSuffix('dn');
        $canonical = $this->replaceDnSuffix('lc_dn');

        return [
            "CASE WHEN $carriesSuffix THEN $stored ELSE $canonical END",
            $canonical,
            $this->replaceDnSuffix('lc_parent_dn'),
        ];
    }

    /**
     * The entry table, for a statement that names the rows it changes by their key.
     */
    protected function entriesByKey(): string
    {
        return 'entries';
    }

    /**
     * Replaces the trailing characters of $column, the first marker naming how many and the second what replaces them.
     */
    protected function replaceDnSuffix(string $column): string
    {
        $text = $this->textOf($column);

        return $this->concat(
            "SUBSTR($text, 1, {$this->charLength($text)} - ?)",
            '?',
        );
    }

    /**
     * The column read as text, so the DN arithmetic counts characters wherever a dialect stores the DN as bytes.
     */
    protected function textOf(string $column): string
    {
        return $column;
    }

    /**
     * Byte length of a DN column; SQLite counts characters on TEXT unless cast to BLOB.
     */
    protected function byteLength(string $column): string
    {
        return "LENGTH(CAST($column AS BLOB))";
    }

    /**
     * Character count, which the DN arithmetic needs: SQLite counts characters for TEXT, MySQL's LENGTH() counts bytes.
     */
    protected function charLength(string $column): string
    {
        return "LENGTH($column)";
    }

    protected function concat(
        string $left,
        string $right,
    ): string {
        return "$left || $right";
    }

    /**
     * Byte-exact comparison, which SQLite already applies to text; a collated one would let a dialect keep a spelling
     * the other adapters discard.
     */
    protected function binaryCompare(
        string $left,
        string $right,
    ): string {
        return "{$this->bytesOf($left)} = {$this->bytesOf($right)}";
    }

    /**
     * The expression as bytes, which SQLite already compares text by.
     */
    protected function bytesOf(string $expression): string
    {
        return $expression;
    }

    /**
     * The rename's condition on the entries beneath its base, binding the scope's value for that base.
     */
    protected function descendantCondition(DescendantScope $scope): string
    {
        return match ($scope) {
            DescendantScope::ParentLinks => 'entry_id IN (' . $this->subtreeWalk() . ')',
            DescendantScope::DnSuffix => "lc_dn LIKE ? ESCAPE '!'",
        };
    }

    /**
     * Descends lc_parent_dn, for a write to cost its subtree rather than the whole table a DN suffix match would scan.
     */
    protected function subtreeWalk(): string
    {
        return <<<SQL
            WITH RECURSIVE subtree AS (
                SELECT entry_id, {$this->dnKey('lc_dn')} AS dn_key
                FROM entries
                WHERE {$this->dnIs('lc_parent_dn')}
                UNION ALL
                SELECT e.entry_id, {$this->dnKey('e.lc_dn')}
                FROM entries e
                INNER JOIN subtree s ON {$this->dnKey('e.lc_parent_dn')} = s.dn_key
            )
            SELECT entry_id FROM subtree
        SQL;
    }
}
