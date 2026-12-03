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

namespace FreeDSx\Ldap\Server\Vlv;

use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;

/**
 * The entries a VLV search returns around its target, with where the target sits in the list.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class VlvWindow
{
    /**
     * @param Entries $entries The window's entries, in list order.
     * @param int $targetPosition The target's position in the list, counted from 1, or 0 for an empty list.
     * @param int $contentCount The number of entries in the list.
     * @param bool $isSizeLimited Whether the window held more entries than the size limit lets the search return.
     * @param HeldResponse $held What the entries hold, counted until the window is freed.
     */
    public function __construct(
        public Entries $entries,
        public int $targetPosition,
        public int $contentCount,
        public bool $isSizeLimited,
        public HeldResponse $held,
    ) {}
}
