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
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\BackendAwareInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadScopeInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\RuleReadScope;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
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
        if (!$this->isAllowed($operation, $token, $dn)) {
            $this->deny();
        }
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

        if (!$this->isModifyAllowed($undecided, $token, $dn)) {
            $this->deny();
        }
    }

    /**
     * @throws OperationException
     */
    public function authorizeRelocation(
        TokenInterface $token,
        Dn $container,
        RelocationAccess $direction,
    ): void {
        if (!$this->isRelocationAllowed($token, $container, $direction)) {
            $this->deny();
        }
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
        $effect = $this->resolveAttributeEffect(
            $token,
            $dn,
            // Options are stripped here, so a rule on the base type cannot be sidestepped by naming one.
            Attribute::normalizeName($attribute),
            $access,
            $this->defaultEffectFor($access),
        );

        if ($effect === Effect::Deny) {
            $this->deny();
        }
    }

    /**
     * @throws OperationException
     */
    public function authorizeControl(
        TokenInterface $token,
        Dn $dn,
        string $controlOid,
    ): void {
        if (!$this->isControlAllowed($controlOid, $token, $dn)) {
            $this->deny();
        }
    }

    /**
     * @throws OperationException
     */
    public function authorizeExtendedOperation(
        TokenInterface $token,
        string $oid,
    ): void {
        if (!$this->isExtendedOperationAllowed($oid, $token)) {
            $this->deny();
        }
    }

    public function mayUseControl(
        TokenInterface $token,
        string $controlOid,
    ): bool {
        return $this->resolveSubjectEffect(
            $this->rules->getControlRules(),
            $this->controlMatches(...),
            $controlOid,
            $token,
            Effect::Deny,
        ) === Effect::Allow;
    }

    /**
     * Denied unless granted: a confidential attribute is withheld from anyone holding no rule for it.
     */
    public function hasConfidentialAccess(
        TokenInterface $token,
        string $attribute,
    ): bool {
        return $this->resolveSubjectEffect(
            $this->rules->getConfidentialAccessRules(),
            $this->confidentialMatches(...),
            $attribute,
            $token,
            Effect::Deny,
        ) === Effect::Allow;
    }

    public function mayFilterOnAttribute(
        TokenInterface $token,
        string $attribute,
    ): bool {
        // Unlike the grant-style questions this defaults to allow, so an anonymous identity is bound by a deny too.
        foreach ($this->rules->getFilterAccessRules() as $rule) {
            if (!$this->namesAttribute($rule->getAttributes(), $attribute)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, null)) {
                continue;
            }

            return $rule->getEffect() === Effect::Allow;
        }

        return true;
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
        return $this->resolveAttributeEffect(
            $token,
            $dn,
            $name,
            AttributeAccess::Read,
            Effect::Allow,
        ) !== Effect::Deny;
    }

    public function isEntryVisible(
        TokenInterface $token,
        Entry $entry,
    ): bool {
        return $this->isAllowed(
            OperationType::Search,
            $token,
            $entry->getDn(),
        );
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
        return $access === AttributeAccess::Write
            ? Effect::Deny
            : Effect::Allow;
    }

    /**
     * Each attribute is decided by the first Modify rule covering it whose target and subject match; any deny refuses.
     *
     * @param non-empty-list<string> $undecided
     */
    private function isModifyAllowed(
        array $undecided,
        TokenInterface $token,
        Dn $dn,
    ): bool {
        foreach ($this->index->modifyRules() as $rule) {
            $covered = $rule->covering($undecided);

            if ($covered === [] || !$rule->getTarget()->matches($dn)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, $dn)) {
                continue;
            }

            if ($rule->getEffect() === Effect::Deny) {
                return false;
            }

            $undecided = array_values(array_diff(
                $undecided,
                $covered,
            ));

            if ($undecided === []) {
                return true;
            }
        }

        return false;
    }

    /**
     * The first rule for the operation whose target and subject match decides; otherwise it is denied.
     */
    private function isAllowed(
        OperationType $operation,
        TokenInterface $token,
        Dn $dn,
    ): bool {
        foreach ($this->index->operationRules($operation) as $rule) {
            if (!$rule->getTarget()->matches($dn)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, $dn)) {
                continue;
            }

            return $rule->getEffect() === Effect::Allow;
        }

        return false;
    }

    private function isRelocationAllowed(
        TokenInterface $token,
        Dn $container,
        RelocationAccess $direction,
    ): bool {
        return $this->resolveEffect(
            $this->rules->getRelocationRules(),
            $this->relocationMatches(...),
            $direction,
            $token,
            $container,
            Effect::Deny,
        ) === Effect::Allow;
    }

    private function relocationMatches(
        RelocationRule $rule,
        RelocationAccess $direction,
    ): bool {
        return $rule->getAccess()->includes($direction);
    }

    private function isControlAllowed(
        string $controlOid,
        TokenInterface $token,
        Dn $dn,
    ): bool {
        return $this->resolveEffect(
            $this->rules->getControlRules(),
            $this->controlMatches(...),
            $controlOid,
            $token,
            $dn,
            Effect::Deny,
        ) === Effect::Allow;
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
     * Extended operations are target-independent, so the subject is matched against the token's own resolved DN.
     */
    private function isExtendedOperationAllowed(
        string $oid,
        TokenInterface $token,
    ): bool {
        return $this->resolveSubjectEffect(
            $this->rules->getExtendedOperationRules(),
            $this->extendedOperationMatches(...),
            $oid,
            $token,
            Effect::Deny,
        ) === Effect::Allow;
    }

    /**
     * The {@see resolveEffect} counterpart for rules carrying no target, so subjects that need one never match.
     * Anonymous identities never match, as they cannot hold a grant.
     *
     * @template TRule of ConfidentialAccessRule|ControlRule|ExtendedOperationRule
     * @template TValue
     * @param TRule[] $rules
     * @param callable(TRule, TValue): bool $selectorMatches
     * @param TValue $selectorValue
     */
    private function resolveSubjectEffect(
        array $rules,
        callable $selectorMatches,
        mixed $selectorValue,
        TokenInterface $token,
        Effect $default,
    ): Effect {
        if (!$token instanceof AuthenticatedTokenInterface) {
            return Effect::Deny;
        }

        foreach ($rules as $rule) {
            if (!$selectorMatches($rule, $selectorValue)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, null)) {
                continue;
            }

            return $rule->getEffect();
        }

        return $default;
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
     * Returns the effect of the first rule whose selector, target, and subject all match; otherwise $default.
     *
     * @template TRule of ControlRule|RelocationRule
     * @template TValue
     * @param TRule[] $rules
     * @param callable(TRule, TValue): bool $selectorMatches
     * @param TValue $selectorValue
     */
    private function resolveEffect(
        array $rules,
        callable $selectorMatches,
        mixed $selectorValue,
        TokenInterface $token,
        Dn $dn,
        Effect $default,
    ): Effect {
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

            return $rule->getEffect();
        }

        return $default;
    }

    private function resolveAttributeEffect(
        TokenInterface $token,
        Dn $dn,
        string $attrName,
        AttributeAccess $access,
        Effect $default,
    ): Effect {
        foreach ($this->index->attributeRules($access, $attrName) as $rule) {
            if (!$rule->getTarget()->matches($dn)) {
                continue;
            }

            if (!$this->subjectMatches($rule->getSubject(), $rule->getEffect(), $token, $dn)) {
                continue;
            }

            return $rule->getEffect();
        }

        return $default;
    }

    /**
     * @throws OperationException
     */
    private function deny(): never
    {
        throw new OperationException(
            self::ACCESS_DENIED,
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
        );
    }
}
