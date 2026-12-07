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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect;

/**
 * An index table whose rows carry their owning entry's naming context, named by its value.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ContextTable: string
{
    case Sidecar = 'entry_attribute_values';

    case Trigrams = 'entry_attribute_trigrams';

    /**
     * The column holding the owning entry's key.
     */
    public function keyColumn(): string
    {
        return match ($this) {
            self::Sidecar,
            self::Trigrams => 'owner_entry_id',
        };
    }
}
