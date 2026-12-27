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

namespace FreeDSx\Ldap\Server\AccessControl\Rule;

use function array_map;
use function array_values;

/**
 * The names a denial reports for the access rules the server always applies.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum BuiltInRule: string
{
    case Administrators = 'built-in:administrators';

    case AuthenticatedReads = 'built-in:authenticated-reads';

    case CredentialProtection = 'built-in:credential-protection';

    case MonitorAccess = 'built-in:monitor-access';

    case Replicas = 'built-in:replicas';

    case SelfPassword = 'built-in:self-password';

    case ServerOwnedEntries = 'built-in:server-owned-entries';

    /**
     * Reported when no rule allows what was asked.
     */
    case NoRule = 'built-in:no-rule';

    /**
     * The name of a stored rule cannot start with this.
     */
    public const PREFIX = 'built-in:';

    /**
     * @return list<AclRuleInterface>
     */
    public function naming(AclRuleInterface ...$rules): array
    {
        return array_map(
            fn(AclRuleInterface $rule): AclRuleInterface => $rule->named($this->value),
            array_values($rules),
        );
    }
}
