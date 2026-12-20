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

namespace FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;

/**
 * Finds the groups deciding a policy's credentials, nested ones included.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface GroupClosureInterface
{
    /**
     * The policy's groups within the base and the administrators groups, nested ones included.
     *
     * @param bool $withMembers Whether to also find who is in them, for a persisting sync.
     *
     * @throws OperationException when they cannot be read
     */
    public function close(
        CredentialPolicy $policy,
        Dn $base,
        bool $withMembers,
    ): WatchedGroups;
}
