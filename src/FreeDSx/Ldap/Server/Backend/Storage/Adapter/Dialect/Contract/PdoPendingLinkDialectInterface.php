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
 * Database-specific SQL for values naming an entry that is not stored yet.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PdoPendingLinkDialectInterface
{
    /**
     * Discards everything an owner had parked, since a write restates which of its values are unresolved.
     *
     * Parameters: [owner_entry_id]
     */
    public function queryDeletePendingForOwner(): string;

    /**
     * INSERT of $count parked values.
     *
     * Parameters: [owner_entry_id, attr_name_lower, attr_options, target_lc_dn, target_value, target_uid, backlinked
     * per value]
     */
    public function queryInsertPending(int $count): string;

    /**
     * Parks a copy of every link to one stored entry.
     *
     * Parameters: [target_lc_dn]
     */
    public function queryParkLinksTo(): string;

    /**
     * Sets which of one owner's parked values back-links will count, those under any of $count attribute names.
     *
     * Parameters: [attr_name_lower per name, then owner_entry_id]
     */
    public function queryRestampPending(int $count): string;

    /**
     * Links every parked value whose target is now stored, skipping any that is already linked.
     *
     * Parameters: [target_lc_dn] when true, none otherwise.
     *
     * @param bool $byDn Limit to one newly stored DN.
     */
    public function queryPromotePending(bool $byDn): string;

    /**
     * Clears the parked values {@see queryPromotePending()} has just linked.
     *
     * Parameters: [target_lc_dn] when true, none otherwise.
     *
     * @param bool $byDn Limit to one newly stored DN.
     */
    public function queryDeletePromotedPending(bool $byDn): string;

    /**
     * The attribute names and options an owner has parked values for.
     *
     * Parameters: [owner_entry_id]
     */
    public function queryPendingNamesForOwner(): string;

    /**
     * The owner's stored DN and the attribute name and options of the first parked value, by its owner's storage key.
     *
     * Parameters: none
     */
    public function queryFirstPending(): string;

    /**
     * Returns a row when anything is parked, which is what promotion checks before doing any work.
     *
     * Parameters: [target_lc_dn] when true, none otherwise.
     *
     * @param bool $byDn Limit to one stored DN.
     */
    public function queryAnyPending(bool $byDn): string;
}
