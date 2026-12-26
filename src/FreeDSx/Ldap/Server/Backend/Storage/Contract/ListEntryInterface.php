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

namespace FreeDSx\Ldap\Server\Backend\Storage\Contract;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;

/**
 * Streams the entries a scope selects. Dn parameters are always normalised (lowercased).
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ListEntryInterface
{
    /**
     * Lazily yield entries per $options scope: direct children when subtree is false; the base entry AND all descendants when true (RFC 4511 §4.5.1.2); empty baseDn lists from the tree root.
     */
    public function list(StorageListOptions $options): EntryStream;

    /**
     * The entries the list would yield up to one past its lookthrough limit, or null when only reading them can tell.
     */
    public function countListed(StorageListOptions $options): ?int;

    /**
     * The entries ordered ahead of a typedown assertion on the primary sort key, or null when only reading can tell.
     */
    public function countAhead(
        StorageListOptions $options,
        string $assertion,
    ): ?int;

    /**
     * The canonical DN of every entry directly below any of the parents, reading no entry and holding nothing open.
     *
     * @param list<string> $parents canonical DNs
     *
     * @return list<string>
     */
    public function childDNs(array $parents): array;

    /**
     * The stored entries at the DNs, in the order given, leaving out any that are not stored.
     *
     * @param list<Dn> $targets
     *
     * @return list<Entry>
     */
    public function entriesAt(
        array $targets,
        EntryProjection $projection = new EntryProjection(),
    ): array;
}
