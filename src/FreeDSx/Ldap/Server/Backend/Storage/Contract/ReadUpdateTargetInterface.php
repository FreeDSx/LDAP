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

namespace FreeDSx\Ldap\Server\Backend\Storage\Contract;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;

/**
 * Reads an update target with its storage identity under the caller's lock.
 *
 * @internal
 */
interface ReadUpdateTargetInterface
{
    public function findForUpdate(
        Dn $dn,
        EntryProjection $projection,
    ): ?EntryUpdateTarget;
}
