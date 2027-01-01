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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;

/**
 * Cross-platform SQL for following a linked attribute, shared by every dialect.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoLinkReachDialectTrait
{
    public function queryLinkReach(
        int $from,
        ?int $holderClasses,
    ): string {
        $reached = $this->reached($from);
        $isHolder = match ($holderClasses) {
            null => '1',
            0 => '0',
            default => $this->holdsByClass($holderClasses),
        };

        // Only a holder's DN is sent back, which keeps a large group's result small.
        return <<<SQL
            $reached
            SELECT x.entry_uuid, CASE WHEN x.is_holder = 1 THEN x.dn END AS dn, x.is_holder
            FROM (
                SELECT e.entry_uuid, e.dn, $isHolder AS is_holder
                FROM reached r
                JOIN entries e ON e.entry_id = r.entry_id
            ) x
        SQL;
    }

    /**
     * The reached entry_ids as a CTE named reached, for a query to select from or join to.
     */
    private function reached(int $from): string
    {
        $named = $this->dnIn(
            'o.lc_dn',
            $from,
        );

        // Only a back-linked value makes a member, and UNION ends a cycle.
        return <<<SQL
            WITH RECURSIVE reached (entry_id) AS (
                SELECT l.target_entry_id
                FROM entry_attribute_links l
                JOIN entries o ON o.entry_id = l.owner_entry_id
                WHERE $named AND l.attr_name_lower = ? AND l.backlinked = 1
                UNION
                SELECT l.target_entry_id
                FROM entry_attribute_links l
                JOIN reached r ON r.entry_id = l.owner_entry_id
                WHERE l.attr_name_lower = ? AND l.backlinked = 1
            )
        SQL;
    }

    private function holdsByClass(int $holderClasses): string
    {
        $markers = SqlFilterUtility::markers($holderClasses);

        return <<<SQL
            EXISTS (
                SELECT 1
                FROM entry_attribute_values v
                WHERE v.owner_entry_id = e.entry_id
                    AND v.attr_name_lower = 'objectclass'
                    AND v.value_lower IN ($markers)
            )
        SQL;
    }
}
