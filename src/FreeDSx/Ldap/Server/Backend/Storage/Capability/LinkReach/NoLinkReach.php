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

/**
 * Stands in for storage with no single read for the walk, leaving it to searches one step at a time.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NoLinkReach implements LinkReachInterface
{
    public function reachedFrom(
        array $from,
        string $attribute,
    ): ?LinkReach {
        return null;
    }
}
