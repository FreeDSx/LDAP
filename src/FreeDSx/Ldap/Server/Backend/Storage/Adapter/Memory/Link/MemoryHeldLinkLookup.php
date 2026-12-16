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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\HeldLinkLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;

/**
 * Answers a write which values an in-memory entry holds under exactly the description it changes.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryHeldLinkLookup implements HeldLinkLookupInterface
{
    public function __construct(private InMemoryStorage $storage) {}

    public function heldLinkValues(
        Dn $owner,
        string $attribute,
        AskedLinks $asked,
    ): array {
        return $this->storage->heldLinkValuesUnder(
            $owner,
            $attribute,
            $asked,
        );
    }
}
