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
 * DN comparisons for a database whose indexes are too narrow for a DN, and hold its SHA-256 instead.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait PdoHashedDnKeyDialectTrait
{
    use PdoDnKeyDialectTrait;

    public function dnKey(string $column): string
    {
        return $column . '_hash';
    }

    protected function dnMarker(): string
    {
        return 'UNHEX(SHA2(?, 256))';
    }
}
