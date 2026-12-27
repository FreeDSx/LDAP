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

use Closure;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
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
use FreeDSx\Ldap\Server\AccessControl\Subject\AdministratorsSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\DnSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\GroupSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\NonAdministratorTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\TargetMatcherInterface;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use WeakMap;

use function array_map;
use function array_values;

/**
 * Spells the attributes and DNs access control rules name by their primary schema names, letting any spelling match,
 * and gives each rule for the administrators to every stored one.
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

    /**
     * @var list<SubjectMatcherInterface>
     */
    private array $administrators;

    public function __construct(
        private Schema $schema,
        private AttributeTypeSpelling $spelling,
        AccessSettings $access = new AccessSettings(),
    ) {
        $this->subjects = new WeakMap();
        $this->administrators = [
            ...array_map(
                static fn(string $dn): SubjectMatcherInterface => (new DnSubjectMatcher($dn))->spelledBy($spelling),
                $access->getAdministrators(),
            ),
            ...array_map(
                static fn(string $dn): SubjectMatcherInterface => (new GroupSubjectMatcher($dn))->spelledBy($spelling),
                $access->getAdministratorGroups(),
            ),
        ];
    }

    public function canonicalize(AclRules $rules): AclRules
    {
        return $rules
            ->replaceOperationRules(...$this->rules(
                $rules->getOperationRules(),
                $this->operationRule(...),
            ))
            ->replaceAttributeRules(...$this->rules(
                $rules->getAttributeRules(),
                $this->attributeRule(...),
            ))
            ->replaceControlRules(...$this->rules(
                $rules->getControlRules(),
                $this->controlRule(...),
            ))
            ->replaceExtendedOperationRules(...$this->rules(
                $rules->getExtendedOperationRules(),
                $this->extendedOperationRule(...),
            ))
            ->replaceConfidentialAccess(...$this->rules(
                $rules->getConfidentialAccessRules(),
                $this->confidentialRule(...),
            ))
            ->replaceRelocationRules(...$this->rules(
                $rules->getRelocationRules(),
                $this->relocationRule(...),
            ))
            ->replaceFilterAccess(...$this->rules(
                $rules->getFilterAccessRules(),
                $this->filterRule(...),
            ))
            ->replaceAdministrators(...$this->administrators);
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

    /**
     * Each rule once per subject it applies to, which leaves the first match deciding as one rule for them all would.
     *
     * @template TRule of AclRuleInterface
     * @param array<TRule> $rules
     * @param Closure(TRule, SubjectMatcherInterface): TRule $spelled
     * @return list<TRule>
     */
    private function rules(
        array $rules,
        Closure $spelled,
    ): array {
        $all = [];

        foreach ($rules as $rule) {
            $subjects = $rule->getSubject() instanceof AdministratorsSubjectMatcher
                ? $this->administrators
                : [$this->subject($rule->getSubject())];

            foreach ($subjects as $subject) {
                $spelledRule = $spelled(
                    $rule,
                    $subject,
                );
                $all[] = $spelledRule === $rule
                    ? $rule
                    : $spelledRule->named($rule->getName());
            }
        }

        return $all;
    }

    private function target(TargetMatcherInterface $target): TargetMatcherInterface
    {
        if ($target instanceof NonAdministratorTargetMatcher) {
            return new NonAdministratorTargetMatcher(
                $this->target($target->getTarget()),
                $this->administrators,
            );
        }

        return $target instanceof DnSpellableInterface
            ? $target->spelledBy($this->spelling)
            : $target;
    }

    /**
     * A rule of a kind this does not know is kept as given.
     */
    private function operationRule(
        OperationRuleInterface $rule,
        SubjectMatcherInterface $subject,
    ): OperationRuleInterface {
        if ($rule instanceof AttributeModifyRule) {
            return $this->attributeModifyRule(
                $rule,
                $subject,
            );
        }

        if (!$rule instanceof OperationRule) {
            return $rule;
        }

        $target = $this->target($rule->getTarget());

        if ($subject === $rule->getSubject() && $target === $rule->getTarget()) {
            return $rule;
        }

        return new OperationRule(
            $rule->getEffect(),
            $subject,
            $target,
            $rule->getOperations(),
            exceptAttributes: $rule->getExceptAttributes(),
        );
    }

    private function attributeModifyRule(
        AttributeModifyRule $rule,
        SubjectMatcherInterface $subject,
    ): AttributeModifyRule {
        return new AttributeModifyRule(
            $rule->getEffect(),
            $subject,
            $this->target($rule->getTarget()),
            $this->names($rule->getAttributes()),
        );
    }

    private function attributeRule(
        AttributeRule $rule,
        SubjectMatcherInterface $subject,
    ): AttributeRule {
        return new AttributeRule(
            $rule->getEffect(),
            $subject,
            $this->target($rule->getTarget()),
            $this->names($rule->getAttributes()),
            $rule->getAccess(),
            exceptAttributes: $rule->getExceptAttributes(),
        );
    }

    private function controlRule(
        ControlRule $rule,
        SubjectMatcherInterface $subject,
    ): ControlRule {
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

    private function extendedOperationRule(
        ExtendedOperationRule $rule,
        SubjectMatcherInterface $subject,
    ): ExtendedOperationRule {
        if ($subject === $rule->getSubject()) {
            return $rule;
        }

        return new ExtendedOperationRule(
            $rule->getEffect(),
            $subject,
            $rule->getExtendedOperationOids(),
        );
    }

    private function confidentialRule(
        ConfidentialAccessRule $rule,
        SubjectMatcherInterface $subject,
    ): ConfidentialAccessRule {
        return $rule->getEffect() === Effect::Allow
            ? ConfidentialAccessRule::allow(
                $subject,
                ...$this->names($rule->getAttributes()),
            )
            : ConfidentialAccessRule::deny(
                $subject,
                ...$this->names($rule->getAttributes()),
            );
    }

    private function relocationRule(
        RelocationRule $rule,
        SubjectMatcherInterface $subject,
    ): RelocationRule {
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

    private function filterRule(
        FilterAccessRule $rule,
        SubjectMatcherInterface $subject,
    ): FilterAccessRule {
        $made = $rule->getEffect() === Effect::Allow
            ? FilterAccessRule::allow(
                $subject,
                ...$this->names($rule->getAttributes()),
            )
            : FilterAccessRule::deny(
                $subject,
                ...$this->names($rule->getAttributes()),
            );

        return $made->except($rule->getExceptAttributes());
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
