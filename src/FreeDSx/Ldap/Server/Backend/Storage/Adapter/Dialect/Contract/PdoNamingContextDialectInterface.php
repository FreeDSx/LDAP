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
 * Database-specific SQL for the naming-context table.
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
}
