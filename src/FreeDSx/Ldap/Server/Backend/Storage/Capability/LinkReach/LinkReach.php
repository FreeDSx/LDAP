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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkReach;

use FreeDSx\Ldap\Entry\Dn;

/**
 * The entries a linked attribute reaches from a set of entries, directly or through the entries between.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class LinkReach
{
    /**
     * @param array<string, true> $entries The lowercased entryUUID of each entry reached.
     * @param array<string, Dn> $holders The DN of each entry reached whose class holds the attribute, by entryUUID.
     */
    public function __construct(
        public array $entries = [],
        public array $holders = [],
    ) {}
}
