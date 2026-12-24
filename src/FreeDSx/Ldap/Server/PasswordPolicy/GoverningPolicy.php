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

namespace FreeDSx\Ldap\Server\PasswordPolicy;

use FreeDSx\Ldap\Entry\Dn;

/**
 * A policy read from the directory, and the entry it was read from.
 *
 * @internal
 */
readonly class GoverningPolicy
{
    public function __construct(
        public Dn $dn,
        public PasswordPolicy $policy,
    ) {}
}
