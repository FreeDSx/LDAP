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

namespace FreeDSx\Ldap\Server\AccessControl\Preset;

use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;

/**
 * Appends a grant letting an identity modify the given attributes of its own entry, by default none that carry
 * authorization, identity or account recovery, as self-service on those is a route to escalation.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SelfServiceWrites implements AclPresetInterface
{
    /**
     * @param list<string> $attributes Attributes writable on one's own entry; an empty list grants nothing.
     */
    public function __construct(private array $attributes = RulePresets::SELF_WRITABLE_ATTRIBUTES) {}

    public function applyTo(AclRules $rules): AclRules
    {
        // An AttributeRule with no attributes named matches every attribute, so an empty list must add no rule at all.
        if ($this->attributes === []) {
            return $rules;
        }

        return $rules->append(
            AttributeModifyRule::allow(
                Subject::self(),
                new AnyTargetMatcher(),
                ...$this->attributes,
            ),
            AttributeRule::allow(
                Subject::self(),
                new AnyTargetMatcher(),
                ...$this->attributes,
            )->forWrite(),
        );
    }
}
