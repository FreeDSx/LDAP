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

/**
 * Cross-platform naming-context SQL shared by every PdoNamingContextDialectInterface implementation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoNamingContextDialectTrait
{
    public function queryNamingContextIdByEntry(): string
    {
        return <<<SQL
            SELECT naming_context_id
            FROM entries
            WHERE lc_dn = ?
        SQL;
    }

    public function queryNamingContextIdBySuffix(): string
    {
        return <<<SQL
            SELECT naming_context_id
            FROM naming_contexts
            WHERE lc_suffix = ?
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
        $descendants = $this->scopedSubtreeIds();

        return <<<SQL
            UPDATE entries
            SET naming_context_id = ?
            WHERE entry_id IN ($descendants)
        SQL;
    }

    /**
     * Entry keys under a DN, supplied by the entry-write dialect's subtree walk.
     */
    abstract protected function scopedSubtreeIds(): string;
}
