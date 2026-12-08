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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\ContextTable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\DescendantScope;

/**
 * Database-specific SQL for the naming-context table and the per-entry context key.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PdoNamingContextDialectInterface
{
    /**
     * Every recorded naming context's key and normalized suffix. Parameters: []
     */
    public function queryNamingContextKeys(): string;

    /**
     * Record a naming context, leaving an existing one untouched. Parameters: [lc_suffix, suffix]
     */
    public function queryInsertNamingContext(): string;

    /**
     * The suffix of each naming context outside the given keys that an entry is stored under. Parameters: the keys
     */
    public function queryUndeclaredInUse(int $declared): string;

    /**
     * Remove each naming context outside the given keys that no entry is stored under. Parameters: the keys
     */
    public function queryDeleteUnused(int $declared): string;

    /**
     * Restamp every entry beneath a parent with a naming context, for a subtree that changed context. Parameters: [naming_context_id, lc_parent_dn]
     */
    public function queryAdoptDescendants(): string;

    /**
     * Move every entry beneath a DN still in a naming context to another one. Parameters: [naming_context_id, previous naming_context_id, lc_dn suffix pattern]
     */
    public function queryMoveContextBelow(): string;

    /**
     * Restamp the table's rows of the entry at a DN when its own row is in another context. Parameters: [naming_context_id, lc_dn, naming_context_id]
     */
    public function queryRestampEntry(ContextTable $table): string;

    /**
     * Restamp the table's rows of the entries the scope finds beneath a DN that are in another context. Parameters: [naming_context_id, scope, naming_context_id]
     */
    public function queryRestampDescendants(
        ContextTable $table,
        DescendantScope $scope,
    ): string;

    /**
     * Restamp the table's rows of the entries beneath a DN still in a naming context. Parameters: [naming_context_id, previous naming_context_id, lc_dn suffix pattern]
     */
    public function queryRestampContextBelow(ContextTable $table): string;
}
