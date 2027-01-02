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

namespace Tests\Support\FreeDSx\Ldap\Server\AccessControl;

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicyFactory;
use FreeDSx\Ldap\Server\AccessControl\Policy\AclRuleNames;
use FreeDSx\Ldap\Server\AccessControl\Policy\BuiltInRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\Stored\AccessRuleCompiler;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;

/**
 * Keeps a search over the generated entries busy without returning any of them.
 */
final readonly class SlowlyHidingPolicyFactory extends AccessPolicyFactory
{
    public function __construct(private int $milliseconds) {}

    public function make(
        Schema $schema,
        AccessSettings $access,
    ): RuleBasedAccessControl {
        $names = new AclRuleNames(
            $schema,
            new AttributeTypeSpelling($schema),
            $access,
        );
        $hidden = OperationRule::deny(
            Subject::anyone(),
            new SlowGeneratedEntriesTarget($this->milliseconds),
            OperationType::Search,
        );

        return new RuleBasedAccessControl($names->canonicalize(BuiltInRules::all($schema)->prepend(
            $hidden,
            ...(new AccessRuleCompiler($schema))->compile($access->getRules()),
        )));
    }
}
