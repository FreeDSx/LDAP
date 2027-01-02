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
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\Policy\Stored\AccessRuleCompiler;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;

/**
 * Builds the access policy of the stored access settings and the built-in rules around them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessPolicyFactory
{
    /**
     * @param Schema $schema The schema whose names the rules may use.
     */
    public function make(
        Schema $schema,
        AccessSettings $access,
    ): RuleBasedAccessControl {
        $names = new AclRuleNames(
            $schema,
            new AttributeTypeSpelling($schema),
            $access,
        );

        $stored = (new AccessRuleCompiler($schema))->compile($access->getRules());

        $rules = $names->canonicalize(BuiltInRules::all($schema)->prepend(...$stored));

        return new RuleBasedAccessControl($rules->prepend(
            BuiltInRules::administratorEntries($rules->getAdministrators()),
        ));
    }
}
