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

    case ReservedContext = 'reserved_context';

    case Administrator = 'administrator';

    case AdministratorsUndecided = 'administrators_undecided';

    case AccountNotLocal = 'account_not_local';

    case OwnNodeMissing = 'own_node_missing';

    case PolicyUnreadable = 'policy_unreadable';

    case UnusablePolicy = 'unusable_policy';

    case UnresolvedDeny = 'unresolved_deny';

    case DeniedSubtree = 'denied_subtree';

    case DeniedGroup = 'denied_group';

    case NotAllowed = 'not_allowed';

    case Undecided = 'undecided';
}
