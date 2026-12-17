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

/**
 * Why a credential policy admits or refuses an account.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum CredentialPolicyReason: string
{
    case Allowed = 'allowed';

    case ReservedContext = 'reserved context';

    case Administrator = 'administrator';

    case AdministratorsUndecided = 'administrators undecided';

    case AccountNotLocal = 'account not local';

    case UnusablePolicy = 'unusable policy';

    case UnresolvedDeny = 'unresolved deny value';

    case DeniedSubtree = 'denied subtree';

    case DeniedGroup = 'denied group';

    case NotAllowed = 'not allowed';

    case Undecided = 'undecided';
}
