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
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\NoOperationSignal;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;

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
     * @param OperationSignalInterface $signal Stops the searches once the sync is given up.
     *
     * @throws OperationException when they cannot be read
     * @throws OperationSignalledException
     */
    public function close(
        CredentialPolicy $policy,
        Dn $base,
        bool $withMembers,
        OperationSignalInterface $signal = new NoOperationSignal(),
    ): WatchedGroups;
}
