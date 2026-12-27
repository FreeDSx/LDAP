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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Entry\Dn;

/**
 * Which sections of the shared configuration a replica could not adopt into the settings it serves.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SharedConfigAdoption
{
    /**
     * @param list<Dn> $unadopted
     * @param bool $isCopyPartial Whether nothing was adopted because no refresh has completed the copy.
     */
    public function __construct(
        public array $unadopted = [],
        public bool $isCopyPartial = false,
    ) {}

    public function isComplete(): bool
    {
        return $this->unadopted === [];
    }

    public function isAdopted(Dn $dn): bool
    {
        foreach ($this->unadopted as $unadopted) {
            if ($dn->isDescendantOf($unadopted)) {
                return false;
            }
        }

        return true;
    }
}
