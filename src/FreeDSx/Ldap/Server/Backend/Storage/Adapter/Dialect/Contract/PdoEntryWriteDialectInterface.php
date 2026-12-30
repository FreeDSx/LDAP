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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;

/**
 * Database-specific SQL for writing the entry table.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PdoEntryWriteDialectInterface
{
    /**
     * The longest DN in bytes the database can store, or null when there is no practical limit.
     */
    public function maxDnLength(): ?int;

    /**
     * The key of the entry at the DN. Parameters: [lc_dn]
     */
    public function queryEntryId(): string;

    /**
     * The entryUUID of the entry at the DN. Parameters: [lc_dn]
     */
    public function queryEntryUuid(): string;

    /**
     * Insert one entry, failing when the DN or entryUUID is taken. Parameters: [entry_uuid, lc_dn, dn, lc_parent_dn, naming_context_id, attributes]
     */
    public function queryInsert(): string;

    /**
     * Rewrite the entry at the DN, keeping its identity. Parameters: [dn, lc_parent_dn, naming_context_id, attributes, lc_dn]
     */
    public function queryUpdate(): string;

    /**
     * Rewrite the attributes of an existing row. Parameters: [attributes, entry_id]
     */
    public function queryUpdateAttributes(): string;

    /**
     * Re-key one entry in place. Parameters: [dn, lc_dn, lc_parent_dn, current lc_dn]
     */
    public function queryRenameEntry(): string;

    /**
     * The key of every entry the scope finds beneath a DN, held for the transaction to change. Parameters: [scope]
     */
    public function queryDescendantIds(DescendantScope $scope): string;

    /**
     * Re-key $count entries from beneath a renamed DN. Parameters end: [..., entry_id, ...]
     */
    public function queryRenameIn(int $count): string;

    /**
     * Find any entry beneath a DN whose stored or canonical DN exceeds a byte limit. Parameters: [scope, max, max]
     */
    public function queryDescendantExceedsDnLength(DescendantScope $scope): string;

    /**
     * Delete the entry at the DN. Parameters: [lc_dn]
     */
    public function queryDelete(): string;

    /**
     * Delete the entries at $count DNs. Parameters: [lc_dn, ...]
     */
    public function queryDeleteIn(int $count): string;
}
