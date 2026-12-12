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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;

/**
 * Reads the identity of a registered node from its stored entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeIdentities
{
    public function __construct(private ReadEntryInterface $entries) {}

    /**
     * The node registered at the DN, or null when none is.
     */
    public function find(Dn $dn): ?NodeIdentity
    {
        if (!NodeEntry::isNode($dn)) {
            return null;
        }
        $entry = $this->entries->find($dn->normalize());

        return $entry === null
            ? null
            : NodeIdentity::fromEntry($entry);
    }
}
