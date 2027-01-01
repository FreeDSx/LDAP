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
 * Cross-platform SQL for parked link values, shared by every {@see PdoPendingLinkDialectInterface} implementation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoPendingLinkDialectTrait
{
    public function queryDeletePendingForOwner(): string
    {
        return <<<SQL
            DELETE FROM entry_link_pending
            WHERE owner_entry_id = ?
        SQL;
    }

    public function queryInsertPending(int $count): string
    {
        $rows = SqlFilterUtility::markers(
            $count,
            '(?, ?, ?, ?, ?, ?, ?)',
        );

        return <<<SQL
            INSERT INTO entry_link_pending
                (owner_entry_id, attr_name_lower, attr_options, target_lc_dn, target_value, target_uid, backlinked)
            VALUES $rows
        SQL;
    }

    public function queryParkLinksTo(): string
    {
        return <<<SQL
            INSERT INTO entry_link_pending
                (owner_entry_id, attr_name_lower, attr_options, target_lc_dn, target_value, target_uid, backlinked)
            SELECT l.owner_entry_id, l.attr_name_lower, l.attr_options, e.lc_dn, e.dn, l.target_uid, l.backlinked
            FROM entry_attribute_links l
            JOIN entries e ON e.entry_id = l.target_entry_id
            WHERE {$this->dnIs('e.lc_dn')}
        SQL;
    }

    public function queryRestampPending(int $count): string
    {
        $backlinked = SqlFilterUtility::isAmong(
            'attr_name_lower',
            $count,
        );

        return <<<SQL
            UPDATE entry_link_pending
            SET backlinked = $backlinked
            WHERE owner_entry_id = ?
        SQL;
    }

    /**
     * NOT EXISTS rather than an ignore clause, which is spelled differently on every engine.
     */
    public function queryPromotePending(bool $byDn): string
    {
        $limit = $byDn
            ? "{$this->dnIs('p.target_lc_dn')} AND"
            : '';

        // Two parked values can name one entry once their keys are rebuilt.
        return <<<SQL
            INSERT INTO entry_attribute_links
                (owner_entry_id, attr_name_lower, attr_options, target_entry_id, target_uid, backlinked)
            SELECT DISTINCT p.owner_entry_id, p.attr_name_lower, p.attr_options, e.entry_id, p.target_uid, p.backlinked
            FROM entry_link_pending p
            JOIN entries e ON {$this->dnKey('e.lc_dn')} = {$this->dnKey('p.target_lc_dn')}
            WHERE $limit NOT EXISTS (
                SELECT 1 FROM entry_attribute_links l
                WHERE l.owner_entry_id = p.owner_entry_id
                  AND l.attr_name_lower = p.attr_name_lower
                  AND l.attr_options = p.attr_options
                  AND l.target_entry_id = e.entry_id
                  AND l.target_uid = p.target_uid
              )
        SQL;
    }

    public function queryDeletePromotedPending(bool $byDn): string
    {
        $limit = $byDn
            ? "{$this->dnIs('target_lc_dn')} AND"
            : '';

        return <<<SQL
            DELETE FROM entry_link_pending
            WHERE $limit {$this->dnKey('target_lc_dn')} IN (SELECT {$this->dnKey('lc_dn')} FROM entries)
        SQL;
    }

    public function queryPendingNamesForOwner(): string
    {
        return <<<SQL
            SELECT DISTINCT attr_name_lower, attr_options
            FROM entry_link_pending
            WHERE owner_entry_id = ?
        SQL;
    }

    public function queryFirstPending(): string
    {
        return <<<SQL
            SELECT e.dn, p.attr_name_lower, p.attr_options
            FROM entry_link_pending p
            JOIN entries e ON e.entry_id = p.owner_entry_id
            ORDER BY p.owner_entry_id, p.attr_name_lower, p.attr_options
            LIMIT 1
        SQL;
    }

    public function queryAnyPending(bool $byDn): string
    {
        $limit = $byDn
            ? "WHERE {$this->dnIs('target_lc_dn')}"
            : '';

        return <<<SQL
            SELECT 1 FROM entry_link_pending $limit LIMIT 1
        SQL;
    }
}
