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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract;

/**
 * Database-specific SQL for the change-journal tables.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PdoJournalDialectInterface
{
    /**
     * Inserts $count journal records. Parameters per record: [seq, origin, created_at, change_type, dn, entry_uuid,
     * authz_id, previous_dn, pre_image, token]
     */
    public function queryJournalInsert(int $count): string;

    /**
     * `UPDATE ldap_change_journal_seq SET seq = seq + ? WHERE id = 1`. Parameters: [count]
     */
    public function queryJournalSeqBump(): string;

    /**
     * `SELECT seq FROM ldap_change_journal_seq WHERE id = 1` — the high-water seq.
     */
    public function queryJournalSeqRead(): string;

    /**
     * The high-water seq and the token of its record, or of the floor when that record was pruned, as `seq`, `token`.
     */
    public function queryJournalHead(): string;

    /**
     * The token of the record at a seq, or of the floor when it sits at that seq, or NULL. Parameters: [seq, seq]
     */
    public function queryJournalTokenAt(): string;

    /**
     * The newest record below a seq, as `seq`, `token`. Parameters: [seq]
     */
    public function queryJournalNewestBelow(): string;

    /**
     * Records the newest pruned record, in a row appends never lock. Parameters: [floorSeq, floorToken]
     */
    public function queryJournalFloorUpdate(): string;

    /**
     * Journal records with seq after the first bound and through the second, ascending, at most the third.
     *
     * Parameters: [afterSeq, throughSeq, limit]
     */
    public function queryJournalReadRange(): string;

    /**
     * `SELECT MIN(seq) FROM ldap_change_journal` — the retained window floor (NULL when empty).
     */
    public function queryJournalMinSeq(): string;

    /**
     * The seq of the Nth-newest record (the smallest seq kept). Parameter bound int: [offset = keepCount - 1]
     */
    public function queryJournalKeepFloor(): string;

    /**
     * `DELETE FROM ldap_change_journal WHERE seq < ?`. Parameters: [floorSeq]
     */
    public function queryJournalDeleteBelow(): string;

    /**
     * `SELECT MIN(seq) FROM ldap_change_journal WHERE created_at >= ?`. Parameters: [cutoffUnixSeconds]
     */
    public function queryJournalAgeKeepFloor(): string;

    /**
     * `SELECT generation FROM ldap_change_journal_seq WHERE id = 1`.
     */
    public function queryJournalGenerationRead(): string;

    /**
     * Claims the generation only while it is unset, so concurrent minters settle on one.
     *
     * Parameters: [generation]
     */
    public function queryJournalGenerationClaim(): string;
}
