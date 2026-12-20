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
use FreeDSx\Ldap\Exception\OperationException;

/**
 * Follows a linked attribute from entries through every entry its back-linked values reach, in one read.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface LinkReachInterface
{
    /**
     * The entries reached, a starting one only when a cycle leads back to it, or null when the caller walks instead.
     *
     * @param list<Dn> $from The entries the walk starts from.
     *
     * @throws OperationException when the store cannot be read
     */
    public function reachedFrom(
        array $from,
        string $attribute,
    ): ?LinkReach;
}
