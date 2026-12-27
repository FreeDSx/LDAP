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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\BackendAwareInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadScopeInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\RuleReadScope;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\BuiltInRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;

/**
 * Evaluates the configured {@see AclRules}; first matching rule wins, otherwise the rule set's default applies.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class RuleBasedAccessControl implements AccessControlInterface, BackendAwareInterface
{
    private AclRules $rules;

    private AclRuleIndex $index;

    public function __construct(?AclRules $rules = null)
    {
        $this->rules = $rules ?? AclRules::default();
        $this->index = AclRuleIndex::of($this->rules);
    }

    public function setBackend(ReadBackendInterface $backend): void
    {
        $allRules = [
            ...$this->rules->getOperationRules(),
            ...$this->rules->getAttributeRules(),
            ...$this->rules->getControlRules(),
            ...$this->rules->getExtendedOperationRules(),
            ...$this->rules->getConfidentialAccessRules(),
            ...$this->rules->getRelocationRules(),
            ...$this->rules->getFilterAccessRules(),
        ];
        $subjects = $this->rules->getAdministrators();

        foreach ($allRules as $rule) {
            $subjects[] = $rule->getSubject();
        }

        foreach ($subjects as $subject) {
            if ($subject instanceof BackendAwareInterface) {
                $subject->setBackend($backend);
            }
        }
    }

    /**
     * The stored administrators the rules were completed with, which a read-only node never admits.
     *
     * @internal
     *
     * @return list<SubjectMatcherInterface>
     */
    public function administrators(): array
    {
        return $this->rules->getAdministrators();
    }

    /**
     * @throws OperationException
     */
    public function authorizeOperation(
        OperationType $operation,
        TokenInterface $token,
        Dn $dn,
    ): void {
        self::assertAllowed(
            $this->operationRuleFor(
                $operation,
                $token,
                $dn,
            ),
            Effect::Deny,
        );
    }

    /**
     * @throws OperationException
     */
    public function authorizeModify(
        TokenInterface $token,
        Dn $dn,
        array $attributes,
    ): void {
        $undecided = array_values(array_unique(array_map(
            Attribute::normalizeName(...),
            $attributes,
        )));

        // With nothing changed only a rule covering every attribute can decide, as for any other operation.
        if ($undecided === []) {
            $this->authorizeOperation(
                OperationType::Modify,
                $token,
                $dn,
            );

            return;
        }

        $this->assertModifyAllowed(
            $undecided,
            $token,
            $dn,
        );
    }

    /**
     * @throws OperationException
     */
    public function authorizeRelocation(
        TokenInterface $token,
        Dn $container,
        RelocationAccess $direction,
    ): void {
        self::assertAllowed(
            $this->ruleFor(
                $this->rules->getRelocationRules(),
                $this->relocationMatches(...),
                $direction,
                $token,
                $container,
            ),
            Effect::Deny,
        );
    }

    /**
     * @throws OperationException
     */
    public function authorizeAttribute(
        TokenInterface $token,
        Dn $dn,
        string $attribute,
        AttributeAccess $access,
    ): void {
        self::assertAllowed(
            $this->attributeRuleFor(
                $token,
                $dn,
                // Options are stripped here, so a rule on the base type cannot be sidestepped by naming one.
                Attribute::normalizeName($attribute),
                $access,
            ),
            $this->defaultEffectFor($access),
        );
    }

    /**
     * @throws OperationException
     */
    public function authorizeControl(
        TokenInterface $token,
        Dn $dn,
        string $controlOid,
    ): void {
        self::assertAllowed(
            $this->ruleFor(
                $this->rules->getControlRules(),
                $this->controlMatches(...),
                $controlOid,
                $token,
                $dn,
            ),
            Effect::Deny,
        );
    }

    /**
     * @throws OperationException
     */
    public function authorizeExtendedOperation(
        TokenInterface $token,
        string $oid,
    ): void {
        self::assertAllowed(
            $this->entrylessRuleFor(
                $this->rules->getExtendedOperationRules(),
                $this->extendedOperationMatches(...),
                $oid,
                $token,
            ),
            Effect::Deny,
        );
    }

    public function mayUseControl(
        TokenInterface $token,
        string $controlOid,
    ): bool {
        $rule = $this->controlRuleFor(
            $token,
            $controlOid,
        );

        return $rule?->getEffect() === Effect::Allow;
    }

    /**
     * Denied unless granted: a confidential attribute is withheld from anyone holding no rule for it.
     */
    public function hasConfidentialAccess(
        TokenInterface $token,
        string $attribute,
    ): bool {
        $rule = $this->confidentialRuleFor(
            $token,
            $attribute,
        );

        return $rule?->getEffect() === Effect::Allow;
    }

    public function mayFilterOnAttribute(
        TokenInterface $token,
        string $attribute,
    ): bool {
        $rule = $this->filterRuleFor(
            $token,
            $attribute,
        );

        return $rule?->getEffect() !== Effect::Deny;
    }

    public function ruleBehind(
        EntrylessRight $right,
        TokenInterface $token,
        string $name,
    ): ?string {
        $rule = match ($right) {
            EntrylessRight::Control => $this->controlRuleFor(
                $token,
                $name,
            ),
            EntrylessRight::ReadConfidential => $this->confidentialRuleFor(
                $token,
                $name,
            ),
            EntrylessRight::Filter => $this->filterRuleFor(
                $token,
                $name,
            ),
        };

        // A subject lookup that failed at the refusal may succeed now and find a grant.
        if ($rule?->getEffect() === Effect::Allow) {
            return null;
        }

        return self::nameOf($rule);
    }

    public function readScope(TokenInterface $token): ReadScopeInterface
    {
        return new RuleReadScope(
            $this,
            $this->index,
            $token,
        );
    }

    /**
     * Whether the rules let $token read an attribute, by its lowercased base name, on the entry at $dn.
     *
     * @internal
     */
    public function isAttributeReadable(
        TokenInterface $token,
        Dn $dn,
        string $name,
    ): bool {
        $rule = $this->attributeRuleFor(
            $token,
            $dn,
            $name,
            AttributeAccess::Read,
        );

        return $rule?->getEffect() !== Effect::Deny;
    }

    public function isEntryVisible(
        TokenInterface $token,
        Entry $entry,
    ): bool {
        $rule = $this->operationRuleFor(
            OperationType::Search,
            $token,
            $entry->getDn(),
        );

        return $rule?->getEffect() === Effect::Allow;
    }

    /**
     * A subject that cannot be decided at all must not silently drop a deny, so it counts as matching for one.
     */
    private function subjectMatches(
        SubjectMatcherInterface $subject,
        Effect $effect,
        TokenInterface $token,
        ?Dn $dn,
    ): bool {
        try {
            return $subject->matches($token, $dn);
        } catch (SubjectEvaluationException) {
            return $effect === Effect::Deny;
        }
    }

    /**
     * Writes require a rule to permit them; reads are permitted unless a rule denies.
     */
    private function defaultEffectFor(AttributeAccess $access): Effect
    {
        return AttributeAccess::Write->includes($access)
            ? Effect::Deny
            : Effect::Allow;
    }

    /**
     * Each attribute is decided by the first Modify rule covering it whose target and subject match; any deny refuses.
     *
     * @param non-empty-list<string> $undecided
     *
     * @throws AccessDeniedException
     */
    private function assertModifyAllowed(
        array $undecided,
        TokenInterface $token,
        Dn $dn,
    ): void {
        foreach ($this->index->modifyRules() as $rule) {
            $covered = $rule->covering($undecided);

            if ($covered === [] || !$rule->getTarget()->matches($dn)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, $dn)) {
                continue;
            }

            if ($rule->getEffect() === Effect::Deny) {
                self::deny($rule);
            }

            $undecided = array_values(array_diff(
                $undecided,
                $covered,
            ));

            if ($undecided === []) {
                return;
            }
        }

        self::deny(null);
    }

    private function operationRuleFor(
        OperationType $operation,
        TokenInterface $token,
        Dn $dn,
    ): ?OperationRuleInterface {
        foreach ($this->index->operationRules($operation) as $rule) {
            if (!$rule->getTarget()->matches($dn)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, $dn)) {
                continue;
            }

            return $rule;
        }

        return null;
    }

    private function relocationMatches(
        RelocationRule $rule,
        RelocationAccess $direction,
    ): bool {
        return $rule->getAccess()->includes($direction);
    }

    private function controlRuleFor(
        TokenInterface $token,
        string $controlOid,
    ): ?ControlRule {
        return $this->entrylessRuleFor(
            $this->rules->getControlRules(),
            $this->controlMatchesWithoutEntry(...),
            $controlOid,
            $token,
        );
    }

    private function controlMatchesWithoutEntry(
        ControlRule $rule,
        string $controlOid,
    ): bool {
        // A deny on some entries leaves the control usable on the others.
        if ($rule->getEffect() === Effect::Deny && !$rule->getTarget() instanceof AnyTargetMatcher) {
            return false;
        }

        return $this->controlMatches(
            $rule,
            $controlOid,
        );
    }

    private function confidentialRuleFor(
        TokenInterface $token,
        string $attribute,
    ): ?ConfidentialAccessRule {
        return $this->entrylessRuleFor(
            $this->rules->getConfidentialAccessRules(),
            $this->confidentialMatches(...),
            $attribute,
            $token,
        );
    }

    /**
     * Unlike a grant, a deny binds an anonymous identity too.
     */
    private function filterRuleFor(
        TokenInterface $token,
        string $attribute,
    ): ?FilterAccessRule {
        foreach ($this->rules->getFilterAccessRules() as $rule) {
            $excepted = $rule->getExceptAttributes();
            $isExcepted = $excepted !== [] && $this->namesAttribute(
                $excepted,
                $attribute,
            );

            if ($isExcepted || !$this->namesAttribute($rule->getAttributes(), $attribute)) {
                continue;
            }

            if ($this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, null)) {
                return $rule;
            }
        }

        return null;
    }

    private function controlMatches(
        ControlRule $rule,
        string $controlOid,
    ): bool {
        return $rule->getControlOids() === []
            || in_array(
                $controlOid,
                $rule->getControlOids(),
                true,
            );
    }

    private function confidentialMatches(
        ConfidentialAccessRule $rule,
        string $attribute,
    ): bool {
        return $this->namesAttribute(
            $rule->getAttributes(),
            $attribute,
        );
    }

    /**
     * Whether a targetless rule's attribute list covers this attribute (an empty list meaning every one).
     *
     * @param string[] $attributes
     */
    private function namesAttribute(
        array $attributes,
        string $attribute,
    ): bool {
        if ($attributes === []) {
            return true;
        }

        foreach ($attributes as $name) {
            if (strcasecmp($name, $attribute) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * The {@see ruleFor} counterpart for rules carrying no target, so subjects that need one never match.
     * Anonymous identities never match, as they cannot hold a grant.
     *
     * @template TRule of ConfidentialAccessRule|ControlRule|ExtendedOperationRule
     * @template TValue
     * @param TRule[] $rules
     * @param callable(TRule, TValue): bool $selectorMatches
     * @param TValue $selectorValue
     * @return ?TRule
     */
    private function entrylessRuleFor(
        array $rules,
        callable $selectorMatches,
        mixed $selectorValue,
        TokenInterface $token,
    ): ?AclRuleInterface {
        if (!$token instanceof AuthenticatedTokenInterface) {
            return null;
        }

        foreach ($rules as $rule) {
            if (!$selectorMatches($rule, $selectorValue)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, null)) {
                continue;
            }

            return $rule;
        }

        return null;
    }

    private function extendedOperationMatches(
        ExtendedOperationRule $rule,
        string $oid,
    ): bool {
        return $rule->getExtendedOperationOids() === []
            || in_array(
                $oid,
                $rule->getExtendedOperationOids(),
                true,
            );
    }

    /**
     * @template TRule of ControlRule|RelocationRule
     * @template TValue
     * @param TRule[] $rules
     * @param callable(TRule, TValue): bool $selectorMatches
     * @param TValue $selectorValue
     */
    private function ruleFor(
        array $rules,
        callable $selectorMatches,
        mixed $selectorValue,
        TokenInterface $token,
        Dn $dn,
    ): ?AclRuleInterface {
        foreach ($rules as $rule) {
            if (!$selectorMatches($rule, $selectorValue)) {
                continue;
            }

            if (!$rule->getTarget()->matches($dn)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, $dn)) {
                continue;
            }

            return $rule;
        }

        return null;
    }

    private function attributeRuleFor(
        TokenInterface $token,
        Dn $dn,
        string $attrName,
        AttributeAccess $access,
    ): ?AttributeRule {
        foreach ($this->index->attributeRules($access, $attrName) as $rule) {
            if (!$rule->getTarget()->matches($dn)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, $dn)) {
                continue;
            }

            return $rule;
        }

        return null;
    }

    /**
     * @throws AccessDeniedException
     */
    private static function assertAllowed(
        ?AclRuleInterface $rule,
        Effect $default,
    ): void {
        $effect = $rule?->getEffect() ?? $default;

        if ($effect === Effect::Deny) {
            self::deny($rule);
        }
    }

    /**
     * @throws AccessDeniedException
     */
    private static function deny(?AclRuleInterface $rule): never
    {
        throw new AccessDeniedException(self::nameOf($rule));
    }

    private static function nameOf(?AclRuleInterface $rule): ?string
    {
        return $rule === null
            ? BuiltInRule::NoRule->value
            : $rule->getName();
    }
}
