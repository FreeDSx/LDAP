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
 * Database-specific SQL for comparing whole DNs through an index.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PdoDnKeyDialectInterface
{
    /**
     * The indexed column that stands for a DN column, for comparing the DN of one row with that of another.
     */
    public function dnKey(string $column): string;

    /**
     * The condition that a DN column holds the bound DN. Parameters: [lc_dn]
     */
    public function dnIs(string $column): string;
}
