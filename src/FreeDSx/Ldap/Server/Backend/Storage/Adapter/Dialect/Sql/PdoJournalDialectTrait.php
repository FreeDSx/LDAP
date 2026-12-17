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
 * Cross-platform change-journal SQL shared by every PdoJournalDialectInterface implementation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoJournalDialectTrait
{
    public function queryJournalInsert(int $count): string
    {
        $rows = SqlFilterUtility::markers(
            $count,
            '(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        );

        return <<<SQL
            INSERT INTO ldap_change_journal
                (seq, origin, created_at, change_type, dn, entry_uuid, authz_id, previous_dn, pre_image, token)
            VALUES $rows
        SQL;
    }

    public function queryJournalSeqBump(): string
    {
        return <<<SQL
            UPDATE ldap_change_journal_seq
            SET seq = seq + ?
            WHERE id = 1
        SQL;
    }

    public function queryJournalSeqRead(): string
    {
        return <<<SQL
            SELECT seq
            FROM ldap_change_journal_seq
            WHERE id = 1
        SQL;
    }

    public function queryJournalHead(): string
    {
        return <<<SQL
            SELECT
                s.seq AS seq,
                COALESCE(j.token, CASE WHEN f.seq = s.seq THEN f.token END) AS token
            FROM ldap_change_journal_seq s
            LEFT JOIN ldap_change_journal j ON j.seq = s.seq
            LEFT JOIN ldap_change_journal_floor f ON f.id = 1
            WHERE s.id = 1
        SQL;
    }

    public function queryJournalTokenAt(): string
    {
        return <<<SQL
            SELECT COALESCE(
                (SELECT token FROM ldap_change_journal WHERE seq = ?),
                (SELECT token FROM ldap_change_journal_floor WHERE id = 1 AND seq = ?)
            )
        SQL;
    }

    public function queryJournalNewestBelow(): string
    {
        return <<<SQL
            SELECT seq, token
            FROM ldap_change_journal
            WHERE seq < ?
            ORDER BY seq DESC
            LIMIT 1
        SQL;
    }

    public function queryJournalFloorUpdate(): string
    {
        return <<<SQL
            UPDATE ldap_change_journal_floor
            SET seq = ?, token = ?
            WHERE id = 1
        SQL;
    }

    public function queryJournalReadRange(): string
    {
        return <<<SQL
            SELECT seq, origin, created_at, change_type, dn, entry_uuid, authz_id, previous_dn, pre_image, token
            FROM ldap_change_journal
            WHERE seq > ? AND seq <= ?
            ORDER BY seq ASC
            LIMIT ?
        SQL;
    }

    public function queryJournalMinSeq(): string
    {
        return <<<SQL
            SELECT MIN(seq)
            FROM ldap_change_journal
        SQL;
    }

    public function queryJournalKeepFloor(): string
    {
        return <<<SQL
            SELECT seq
            FROM ldap_change_journal
            ORDER BY seq DESC
            LIMIT 1 OFFSET ?
        SQL;
    }

    public function queryJournalDeleteBelow(): string
    {
        return <<<SQL
            DELETE FROM ldap_change_journal
            WHERE seq < ?
        SQL;
    }

    public function queryJournalAgeKeepFloor(): string
    {
        return <<<SQL
            SELECT MIN(seq)
            FROM ldap_change_journal
            WHERE created_at >= ?
        SQL;
    }

    public function queryJournalGenerationRead(): string
    {
        return <<<SQL
            SELECT generation
            FROM ldap_change_journal_seq
            WHERE id = 1
        SQL;
    }

    public function queryJournalGenerationClaim(): string
    {
        return <<<SQL
            UPDATE ldap_change_journal_seq
            SET generation = ?
            WHERE id = 1 AND generation = ''
        SQL;
    }
}
