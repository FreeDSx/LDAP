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
