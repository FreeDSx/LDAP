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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ContextTable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;

use function array_fill;
use function implode;

/**
 * Cross-platform naming-context SQL shared by every PdoNamingContextDialectInterface implementation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoNamingContextDialectTrait
{
    public function queryNamingContextKeys(): string
    {
        return <<<SQL
            SELECT naming_context_id, lc_suffix
            FROM naming_contexts
        SQL;
    }

    public function queryUndeclaredInUse(int $declared): string
    {
        $undeclared = self::undeclared(
            'nc.naming_context_id',
            $declared,
        );

        return <<<SQL
            SELECT suffix
            FROM naming_contexts nc
            WHERE $undeclared
              EXISTS (
                  SELECT 1
                  FROM entries e
                  WHERE e.naming_context_id = nc.naming_context_id
              )
        SQL;
    }

    public function queryDeleteUnused(int $declared): string
    {
        $undeclared = self::undeclared(
            'naming_context_id',
            $declared,
        );

        return <<<SQL
            DELETE FROM naming_contexts
            WHERE $undeclared
              NOT EXISTS (
                  SELECT 1
                  FROM entries e
                  WHERE e.naming_context_id = naming_contexts.naming_context_id
              )
        SQL;
    }

    public function queryInsertNamingContext(): string
    {
        return <<<SQL
            INSERT INTO naming_contexts (lc_suffix, suffix)
            VALUES (?, ?)
            ON CONFLICT(lc_suffix) DO NOTHING
        SQL;
    }

    public function queryAdoptDescendants(): string
    {
        return $this->contextRestamp(
            'entries',
            'entry_id',
            $this->scopedSubtreeIds(),
        );
    }

    /**
     * Matched by DN rather than parent links to reach an entry beneath an unstored ancestor.
     */
    public function queryMoveContextBelow(): string
    {
        return <<<SQL
            UPDATE entries
            SET naming_context_id = ?
            WHERE naming_context_id = ?
              AND lc_dn LIKE ? ESCAPE '!'
        SQL;
    }

    public function queryRestampEntry(ContextTable $table): string
    {
        return $this->contextRestamp(
            $table->value,
            $table->keyColumn(),
            <<<SQL
                SELECT entry_id
                FROM entries
                WHERE lc_dn = ?
                  AND naming_context_id <> ?
            SQL,
        );
    }

    public function queryRestampDescendants(
        ContextTable $table,
        DescendantScope $scope,
    ): string {
        return $this->contextRestamp(
            $table->value,
            $table->keyColumn(),
            $this->descendantsOutsideContext($scope),
        );
    }

    public function queryRestampContextBelow(ContextTable $table): string
    {
        return $this->contextRestamp(
            $table->value,
            $table->keyColumn(),
            <<<SQL
                SELECT entry_id
                FROM entries
                WHERE naming_context_id = ?
                  AND lc_dn LIKE ? ESCAPE '!'
            SQL,
        );
    }

    /**
     * Sets a naming context, bound first, on the rows of a table whose key the id select picks.
     */
    protected function contextRestamp(
        string $table,
        string $keyColumn,
        string $ids,
    ): string {
        return <<<SQL
            UPDATE $table
            SET naming_context_id = ?
            WHERE $keyColumn IN ($ids)
        SQL;
    }

    /**
     * Entry keys under a DN, supplied by the entry-write dialect's subtree walk.
     */
    abstract protected function scopedSubtreeIds(): string;

    /**
     * Keys of the entries a scope finds beneath a DN outside a naming context, supplied by the entry-write dialect.
     */
    abstract protected function descendantsOutsideContext(DescendantScope $scope): string;

    /**
     * The condition leaving out the declared keys, joined to what follows; with none declared, every key is undeclared.
     */
    private static function undeclared(
        string $column,
        int $declared,
    ): string {
        if ($declared === 0) {
            return '';
        }
        $keys = implode(
            ', ',
            array_fill(
                0,
                $declared,
                '?',
            ),
        );

        return "$column NOT IN ($keys) AND";
    }
}
