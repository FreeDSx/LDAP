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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Link\UnresolvedReference;

/**
 * Stands in for storage that keeps values as written rather than as references, so nothing is ever left unresolved.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ResolvedReferences implements ReferenceIntegrityInterface
{
    /**
     * Never any, since a value kept as written names whatever it says.
     */
    public function unresolvedReferences(Dn $owner): array
    {
        return [];
    }

    /**
     * None is ever left unresolved by a value kept as written.
     */
    public function firstUnresolvedReference(): ?UnresolvedReference
    {
        return null;
    }

    public function isBoundByName(): bool
    {
        return true;
    }
}
