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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality\MemoryEqualityIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryLinkIndex;

/**
 * Read-only view of the arrays and indexes backing an in-memory store for a single list operation.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryDataset
{
    /**
     * @param array<string, Entry> $entries Entries keyed by normalised DN string
     * @param array<string, int> $keys Entry key per normalised DN string
     * @param array<string, array<string, true>> $childrenOf Child normalised DN strings keyed by parent
     */
    public function __construct(
        public array $entries,
        public array $keys,
        public array $childrenOf,
        public MemoryLinkIndex $links,
        public MemoryEqualityIndex $equality,
    ) {}
}
