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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\LinkKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;

/**
 * Cross-platform link read SQL shared by every PdoLinkReadDialectInterface implementation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoLinkReadDialectTrait
{
    public function queryLinksFor(LinkKeys $owners): string
    {
        $covered = $owners->condition('l.owner_entry_id');

        return <<<SQL
            SELECT l.owner_entry_id AS key_entry_id, l.attr_name_lower, l.attr_options, e.dn, l.target_uid
            FROM entry_attribute_links l
            JOIN entries e ON e.entry_id = l.target_entry_id
            WHERE $covered
            ORDER BY l.owner_entry_id, l.attr_name_lower, l.attr_options, l.target_entry_id, l.target_uid
        SQL;
    }

    public function queryLinksForUpTo(LinkKeys $owners): string
    {
        return $this->queryLinksFor($owners) . ' LIMIT ?';
    }

    public function queryOversizedLinks(LinkKeys $owners): string
    {
        $covered = $owners->condition('owner_entry_id');

        return <<<SQL
            SELECT owner_entry_id AS key_entry_id, attr_name_lower, attr_options
            FROM entry_attribute_links
            WHERE $covered
            GROUP BY owner_entry_id, attr_name_lower, attr_options
            HAVING COUNT(*) > ?
        SQL;
    }

    public function queryLinksForExcept(LinkKeys $owners): string
    {
        $covered = $owners->condition('l.owner_entry_id');
        $oversized = $this->queryOversizedLinks($owners);

        return <<<SQL
            SELECT l.owner_entry_id AS key_entry_id, l.attr_name_lower, l.attr_options, e.dn, l.target_uid
            FROM entry_attribute_links l
            JOIN entries e ON e.entry_id = l.target_entry_id
            LEFT JOIN ($oversized) o
              ON o.key_entry_id = l.owner_entry_id
              AND o.attr_name_lower = l.attr_name_lower
              AND o.attr_options = l.attr_options
            WHERE $covered
              AND o.key_entry_id IS NULL
            ORDER BY l.owner_entry_id, l.attr_name_lower, l.attr_options, l.target_entry_id, l.target_uid
        SQL;
    }

    public function queryHeldLinkValues(
        int $count,
        int $options,
    ): string {
        $named = $this->dnIn(
            't.lc_dn',
            $count,
        );
        $held = SqlFilterUtility::optionsPredicate(
            'l.attr_options',
            $options,
        );

        return <<<SQL
            SELECT t.lc_dn, l.target_uid
            FROM entry_attribute_links l
            JOIN entries o ON o.entry_id = l.owner_entry_id
            JOIN entries t ON t.entry_id = l.target_entry_id
            WHERE {$this->dnIs('o.lc_dn')} AND l.attr_name_lower = ?$held AND $named
        SQL;
    }

    public function queryLinkValues(int $options): string
    {
        $held = SqlFilterUtility::optionsPredicate(
            'l.attr_options',
            $options,
        );

        return <<<SQL
            SELECT t.dn, l.target_uid
            FROM entry_attribute_links l
            JOIN entries o ON o.entry_id = l.owner_entry_id
            JOIN entries t ON t.entry_id = l.target_entry_id
            WHERE {$this->dnIs('o.lc_dn')} AND l.attr_name_lower = ?$held
        SQL;
    }

    public function queryAnyLinkValue(int $options): string
    {
        return $this->queryLinkValues($options) . ' LIMIT 1';
    }

    public function queryLinksForAttribute(): string
    {
        return <<<SQL
            SELECT l.owner_entry_id AS key_entry_id, l.attr_name_lower, l.attr_options, e.dn, l.target_uid
            FROM entry_attribute_links l
            JOIN entries e ON e.entry_id = l.target_entry_id
            WHERE l.owner_entry_id = ? AND l.attr_name_lower = ? AND l.attr_options = ?
            ORDER BY l.target_entry_id, l.target_uid
            LIMIT ?
        SQL;
    }

    public function queryLinksForAttributeFrom(): string
    {
        return $this->queryLinksForAttribute() . ' OFFSET ?';
    }
}
