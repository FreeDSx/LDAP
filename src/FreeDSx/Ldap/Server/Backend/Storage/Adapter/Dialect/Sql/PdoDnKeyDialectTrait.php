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
 * DN comparisons for a database that indexes the DN columns themselves.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoDnKeyDialectTrait
{
    public function dnKey(string $column): string
    {
        return $column;
    }

    public function dnIs(string $column): string
    {
        return "{$this->dnKey($column)} = {$this->dnMarker()}";
    }

    /**
     * The condition that a DN column holds any of the bound DNs.
     */
    protected function dnIn(
        string $column,
        int $count,
    ): string {
        $markers = SqlFilterUtility::markers(
            $count,
            $this->dnMarker(),
        );

        return "{$this->dnKey($column)} IN ($markers)";
    }

    /**
     * The marker that turns a bound DN into what the indexed column holds.
     */
    protected function dnMarker(): string
    {
        return '?';
    }
}
