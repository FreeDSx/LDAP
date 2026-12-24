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

namespace FreeDSx\Ldap\Server\AccessControl\Policy;

use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\ServerOptions;

/**
 * Swaps a reloaded access policy into the one that connections already open decide with.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessControlReloader
{
    public function __construct(private ReloadableAccessControl $accessControl) {}

    public function apply(ServerOptions $reloaded): void
    {
        // Spelled by the reloaded schema, as it can name types the schema the server started with does not.
        $schema = $reloaded->getSchema();
        $names = new AclRuleNames(
            $schema,
            new AttributeTypeSpelling($schema),
        );

        $this->accessControl->replace(new RuleBasedAccessControl($names->canonicalize($reloaded->getAclRules())));
    }
}
