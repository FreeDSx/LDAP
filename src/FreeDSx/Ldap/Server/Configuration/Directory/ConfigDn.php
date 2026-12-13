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
 * Every entry the server keeps in cn=config at a fixed name.
 *
 * @internal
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

    case Shared = 'cn=shared,cn=config';

    case Limits = 'cn=limits,cn=shared,cn=config';

    case Auth = 'cn=auth,cn=shared,cn=config';

    case Password = 'cn=password,cn=shared,cn=config';

    case Replication = 'cn=replication,cn=shared,cn=config';

    case Nodes = 'cn=nodes,cn=shared,cn=config';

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
}
