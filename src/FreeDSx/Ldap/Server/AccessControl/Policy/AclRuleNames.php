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
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Spelling\DnSpellableInterface;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;
use WeakMap;

use function array_map;
use function array_values;

/**
 * Spells the attributes and DNs access control rules name by their primary schema names, letting any spelling match.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AclRuleNames
{
    /**
     * @var WeakMap<SubjectMatcherInterface, SubjectMatcherInterface>
     */
    private WeakMap $subjects;

    public function __construct(
        private Schema $schema,
        private AttributeTypeSpelling $spelling,
    ) {
        $this->subjects = new WeakMap();
    }

    public function canonicalize(AclRules $rules): AclRules
    {
        return $rules
            ->replaceOperationRules(...array_map(
                $this->operationRule(...),
                $rules->getOperationRules(),
            ))
            ->replaceAttributeRules(...array_map(
                $this->attributeRule(...),
                $rules->getAttributeRules(),
            ))
            ->replaceControlRules(...array_map(
                $this->controlRule(...),
                $rules->getControlRules(),
            ))
            ->replaceExtendedOperationRules(...array_map(
                $this->extendedOperationRule(...),
                $rules->getExtendedOperationRules(),
            ))
            ->replaceConfidentialAccess(...array_map(
                $this->confidentialRule(...),
                $rules->getConfidentialAccessRules(),
            ))
            ->replaceRelocationRules(...array_map(
                $this->relocationRule(...),
                $rules->getRelocationRules(),
            ))
            ->replaceFilterAccess(...array_map(
                $this->filterRule(...),
                $rules->getFilterAccessRules(),
            ))
            ->replaceAdministrators(...array_map(
                $this->subject(...),
                $rules->getAdministrators(),
            ));
    }

    /**
     * One subject respells to one shared copy, keeping a group's backend and membership reads common to every rule.
     */
    public function subject(SubjectMatcherInterface $subject): SubjectMatcherInterface
    {
        if (!$subject instanceof DnSpellableInterface) {
            return $subject;
        }

        $spelled = $this->subjects[$subject] ?? $subject->spelledBy($this->spelling);

        // A subject mapped to itself would keep its own entry alive.
        if ($spelled !== $subject) {
            $this->subjects[$subject] = $spelled;
        }

        return $spelled;
    }

    private function target(TargetMatcherInterface $target): TargetMatcherInterface
    {
        return $target instanceof DnSpellableInterface
            ? $target->spelledBy($this->spelling)
            : $target;
    }

    /**
     * A rule of a kind this does not know is kept as given.
     */
    private function operationRule(OperationRuleInterface $rule): OperationRuleInterface
    {
        if ($rule instanceof AttributeModifyRule) {
            return $this->attributeModifyRule($rule);
        }

        if (!$rule instanceof OperationRule) {
            return $rule;
        }

        $subject = $this->subject($rule->getSubject());
        $target = $this->target($rule->getTarget());

        if ($subject === $rule->getSubject() && $target === $rule->getTarget()) {
            return $rule;
        }

        return new OperationRule(
            $rule->getEffect(),
            $subject,
            $target,
            $rule->getOperations(),
        );
    }

    private function attributeModifyRule(AttributeModifyRule $rule): AttributeModifyRule
    {
        return new AttributeModifyRule(
            $rule->getEffect(),
            $this->subject($rule->getSubject()),
            $this->target($rule->getTarget()),
            $this->names($rule->getAttributes()),
        );
    }

    private function attributeRule(AttributeRule $rule): AttributeRule
    {
        return new AttributeRule(
            $rule->getEffect(),
            $this->subject($rule->getSubject()),
            $this->target($rule->getTarget()),
            $this->names($rule->getAttributes()),
            $rule->getAccess(),
        );
    }

    private function controlRule(ControlRule $rule): ControlRule
    {
        $subject = $this->subject($rule->getSubject());
        $target = $this->target($rule->getTarget());

        if ($subject === $rule->getSubject() && $target === $rule->getTarget()) {
            return $rule;
        }

        return new ControlRule(
            $rule->getEffect(),
            $subject,
            $target,
            $rule->getControlOids(),
        );
    }

    private function extendedOperationRule(ExtendedOperationRule $rule): ExtendedOperationRule
    {
        $subject = $this->subject($rule->getSubject());

        if ($subject === $rule->getSubject()) {
            return $rule;
        }

        return new ExtendedOperationRule(
            $rule->getEffect(),
            $subject,
            $rule->getExtendedOperationOids(),
        );
    }

    private function confidentialRule(ConfidentialAccessRule $rule): ConfidentialAccessRule
    {
        return $rule->getEffect() === Effect::Allow
            ? ConfidentialAccessRule::allow(
                $this->subject($rule->getSubject()),
                ...$this->names($rule->getAttributes()),
            )
            : ConfidentialAccessRule::deny(
                $this->subject($rule->getSubject()),
                ...$this->names($rule->getAttributes()),
            );
    }

    private function relocationRule(RelocationRule $rule): RelocationRule
    {
        $subject = $this->subject($rule->getSubject());
        $target = $this->target($rule->getTarget());

        if ($subject === $rule->getSubject() && $target === $rule->getTarget()) {
            return $rule;
        }

        return new RelocationRule(
            $rule->getEffect(),
            $subject,
            $target,
            $rule->getAccess(),
        );
    }

    private function filterRule(FilterAccessRule $rule): FilterAccessRule
    {
        return $rule->getEffect() === Effect::Allow
            ? FilterAccessRule::allow(
                $this->subject($rule->getSubject()),
                ...$this->names($rule->getAttributes()),
            )
            : FilterAccessRule::deny(
                $this->subject($rule->getSubject()),
                ...$this->names($rule->getAttributes()),
            );
    }

    /**
     * @param string[] $names
     * @return list<string>
     */
    private function names(array $names): array
    {
        return array_values(array_map(
            $this->schema->canonicalAttributeName(...),
            $names,
        ));
    }
}
