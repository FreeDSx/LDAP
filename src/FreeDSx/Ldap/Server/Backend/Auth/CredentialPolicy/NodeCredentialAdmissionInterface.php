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

namespace FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Decides whether an identity may hold an account's credentials, as a node's credential policy does.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface NodeCredentialAdmissionInterface
{
    /**
     * @throws OperationException when it cannot be decided
     */
    public function admits(
        TokenInterface $token,
        Dn $account,
    ): bool;
}
