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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract;

/**
 * Database-specific SQL for following a linked attribute from entries through every entry it reaches.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PdoLinkReachDialectInterface
{
    /**
     * The entry_uuid of each entry reached, whether a class given holds the attribute there, and the dn where one does.
     *
     * Parameters: [each starting lc_dn, the attribute, the attribute, each holder class]
     *
     * @param ?int $holderClasses How many holder classes are bound, or null when an entry of any class holds it.
     */
    public function queryLinkReach(
        int $from,
        ?int $holderClasses,
    ): string;
}
