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
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Admits every account, for a server that applies no node's credential policy.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NoNodeCredentialAdmission implements NodeCredentialAdmissionInterface
{
    public function admits(
        TokenInterface $token,
        Dn $account,
    ): bool {
        return true;
    }
}
