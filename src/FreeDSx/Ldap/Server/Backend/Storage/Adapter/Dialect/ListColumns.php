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

use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;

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
     * The entry key and both spellings of the DN.
     */
    case Names;

    /**
     * The stored entry.
     */
    case Entries;

    /**
     * The stored entry, flagged with whether it has children.
     */
    case EntriesWithChildFlag;

    public static function forEntries(EntryProjection $projection): self
    {
        return match (true) {
            $projection->withHasSubordinates => self::EntriesWithChildFlag,
            $projection->attributes === [] => self::Names,
            default => self::Entries,
        };
    }
}
