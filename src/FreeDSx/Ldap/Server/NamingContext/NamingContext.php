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

namespace FreeDSx\Ldap\Server\NamingContext;

use FreeDSx\Ldap\Entry\Dn;

/**
 * A directory suffix declared as a first-class naming context, paired with the kind of data it holds.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NamingContext
{
    public function __construct(
        private Dn $suffix,
        private NamingContextKind $kind,
    ) {}

    public function suffix(): Dn
    {
        return $this->suffix;
    }

    public function kind(): NamingContextKind
    {
        return $this->kind;
    }

    /**
     * Whether the DN names this context's root exactly.
     */
    public function isRoot(Dn $dn): bool
    {
        return $dn->equals($this->suffix);
    }

    /**
     * Whether the DN is this context's root or an entry beneath it.
     */
    public function contains(Dn $dn): bool
    {
        return $dn->equals($this->suffix)
            || $dn->isDescendantOf($this->suffix);
    }
}
