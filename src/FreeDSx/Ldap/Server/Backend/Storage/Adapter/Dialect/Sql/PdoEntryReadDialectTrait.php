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
 * Cross-platform entry read SQL shared by every PdoEntryReadDialectInterface implementation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoEntryReadDialectTrait
{
    public function queryExists(): string
    {
        return <<<SQL
            SELECT 1
            FROM entries
            WHERE {$this->dnIs('lc_dn')}
            LIMIT 1
        SQL;
    }

    public function queryFetchEntry(): string
    {
        return <<<SQL
            SELECT entry_id, dn, attributes,
                EXISTS (
                    SELECT 1 FROM entry_attribute_links l WHERE l.owner_entry_id = entries.entry_id
                ) AS has_links
            FROM entries
            WHERE {$this->dnIs('lc_dn')}
        SQL;
    }

    public function queryFetchEntryByUuid(): string
    {
        return <<<SQL
            SELECT entry_id, dn, attributes,
                EXISTS (
                    SELECT 1 FROM entry_attribute_links l WHERE l.owner_entry_id = entries.entry_id
                ) AS has_links
            FROM entries
            WHERE entry_uuid = ?
        SQL;
    }

    public function queryFetchEntryForUpdate(bool $withLinkState = true): string
    {
        if (!$withLinkState) {
            return <<<SQL
                SELECT entry_id, dn, attributes, entry_uuid, naming_context_id
                FROM entries
                WHERE {$this->dnIs('lc_dn')}
            SQL;
        }

        return <<<SQL
            SELECT entry_id, dn, attributes, entry_uuid, naming_context_id,
                EXISTS (
                    SELECT 1 FROM entry_attribute_links l WHERE l.owner_entry_id = entries.entry_id
                ) AS has_links,
                EXISTS (
                    SELECT 1 FROM entry_link_pending p WHERE p.owner_entry_id = entries.entry_id
                ) AS has_pending_links
            FROM entries
            WHERE {$this->dnIs('lc_dn')}
        SQL;
    }

    public function queryHasChildren(): string
    {
        return <<<SQL
            SELECT 1
            FROM entries
            WHERE {$this->dnIs('lc_parent_dn')}
            LIMIT 1
        SQL;
    }

    public function queryRootDnList(): string
    {
        return <<<SQL
            SELECT dn
            FROM entries
            WHERE lc_parent_dn = ''
               OR {$this->dnKey('lc_parent_dn')} NOT IN (SELECT {$this->dnKey('lc_dn')} FROM entries)
        SQL;
    }
}
