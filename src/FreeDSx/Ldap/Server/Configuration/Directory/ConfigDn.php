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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Dn;

/**
 * Every entry the server keeps at a fixed name, in its own cn=config or in the cn=shared every node holds.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum ConfigDn: string
{
    case Root = 'cn=config';

    case Manager = 'cn=manager,cn=config';

    case SystemPolicies = 'cn=system policies,cn=config';

    case ManagerPolicy = 'cn=manager,cn=system policies,cn=config';

    case NodePolicy = 'cn=nodes,cn=system policies,cn=config';

    case Sync = 'cn=sync,cn=config';

    case DataSync = 'cn=data sync,cn=config';

    case NodeCredential = 'cn=node credential,cn=config';

    case Shared = 'cn=shared';

    case Access = 'cn=access,cn=shared';

    case Limits = 'cn=limits,cn=shared';

    case Auth = 'cn=auth,cn=shared';

    case Password = 'cn=password,cn=shared';

    case PasswordPolicies = 'cn=password policies,cn=shared';

    case DefaultPasswordPolicy = 'cn=default,cn=password policies,cn=shared';

    case Replication = 'cn=replication,cn=shared';

    case Nodes = 'cn=nodes,cn=shared';

    case Sasl = 'cn=sasl,cn=shared';

    case Schemas = 'cn=schema,cn=shared';

    public function dn(): Dn
    {
        return new Dn($this->value);
    }

    /**
     * Whether the DN names this entry or one beneath it.
     */
    public function contains(Dn $dn): bool
    {
        return $dn->isDescendantOf($this->dn());
    }

    /**
     * Whether the value is the DN of an entry outside cn=config and cn=shared.
     *
     * @internal
     */
    public static function isOutside(string $dn): bool
    {
        return $dn !== ''
            && Dn::isValid($dn)
            && !self::Root->contains(new Dn($dn))
            && !self::Shared->contains(new Dn($dn));
    }
}
