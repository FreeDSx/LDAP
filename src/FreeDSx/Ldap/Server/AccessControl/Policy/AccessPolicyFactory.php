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
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\Stored\AccessRuleCompiler;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;

/**
 * Builds the access policy of the stored access settings and the configured rules after them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AccessPolicyFactory
{
    /**
     * @param Schema $schema The schema configured along with the rules, whose names they may use.
     */
    public function make(
        AclRules $rules,
        Schema $schema,
        AccessSettings $access,
    ): RuleBasedAccessControl {
        $names = new AclRuleNames(
            $schema,
            new AttributeTypeSpelling($schema),
            $access,
        );

        $stored = (new AccessRuleCompiler($schema))->compile($access->getRules());

        return new RuleBasedAccessControl($names->canonicalize($rules->prepend(...$stored)));
    }
}
