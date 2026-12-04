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

use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;

/**
 * A VLV target's position in a list storage counted, with how it was placed and which subentries the list holds.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PlacedTarget
{
    public function __construct(
        public int $position,
        public int $listSize,
        public TargetPlacement $placement,
        public SubentryVisibility $subentries,
    ) {}
}
