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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;

/**
 * A read over the entries in key order, checking each against one leaf and passing no more than a budget per batch.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryWalk
{
    /**
     * @param int $budget The entries a batch may pass over before reading the leaf's matches takes over.
     */
    public function __construct(
        public SidecarLeaf $leaf,
        public int $budget,
    ) {}
}
