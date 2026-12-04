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
 * What a list query selects for each entry it reads.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ListColumns
{
    /**
     * The entry key alone, for a query that only orders or counts the list.
     */
    case Keys;

    /**
     * The stored entry.
     */
    case Entries;

    /**
     * The stored entry, flagged with whether it has children.
     */
    case EntriesWithChildFlag;

    public static function forEntries(bool $withChildFlag): self
    {
        return $withChildFlag
            ? self::EntriesWithChildFlag
            : self::Entries;
    }
}
