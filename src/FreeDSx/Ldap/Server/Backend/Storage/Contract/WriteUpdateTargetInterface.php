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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;

/**
 * Updates a target loaded under the same transaction and lock.
 *
 * @internal
 */
interface WriteUpdateTargetInterface
{
    /**
     * Returns whether linked values may have changed or remained unresolved.
     */
    public function storeUpdate(
        EntryUpdateTarget $target,
        Entry $entry,
        LinkDelta $links,
    ): bool;
}
