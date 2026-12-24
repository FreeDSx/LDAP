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
     */
    public function __construct(public array $unadopted = []) {}

    public function isComplete(): bool
    {
        return $this->unadopted === [];
    }
}
