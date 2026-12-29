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

namespace FreeDSx\Ldap\Server\AccessControl\Policy\Stored;

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;

/**
 * Turns what a stored rule says of attributes for one subject into the rules the server evaluates.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AttributeGrant
{
    public function __construct(
        private Effect $effect,
        private AccessScope $scope,
        private SubjectMatcherInterface $subject,
        private GrantedEntries $entries,
        private CoveredAttributes $attributes,
    ) {}

    /**
     * @return list<AttributeRule>
     */
    public function add(): array
    {
        return $this->attributeRules(AttributeAccess::Add);
    }

    /**
     * @return list<AclRuleInterface>
     */
    public function modify(): array
    {
        $rules = [];

        foreach ($this->scope->targets as $target) {
            if ($this->attributes->isEvery) {
                $rules[] = new OperationRule(
                    $this->effect,
                    $this->subject,
                    $this->entries->forOperation($target),
                    [OperationType::Modify],
                    exceptAttributes: $this->protectedFromAllow(),
                );
            }

            if ($this->attributes->names !== []) {
                $rules[] = new AttributeModifyRule(
                    $this->effect,
                    $this->subject,
                    $this->entries->forOperation($target),
                    $this->attributes->names,
                );
            }
        }

        return [
            ...$rules,
            ...$this->attributeRules(AttributeAccess::Modify),
        ];
    }

    /**
     * @return list<AclRuleInterface>
     */
    public function read(): array
    {
        $rules = $this->attributeRules(AttributeAccess::Read);

        // There is no entry yet when a filter is decided.
        return $this->entries->applyWithoutAnEntry()
            ? [
                ...$rules,
                ...$this->filter(),
            ]
            : $rules;
    }

    /**
     * @return list<FilterAccessRule>
     */
    public function filter(): array
    {
        $rules = [];

        if ($this->attributes->isEvery) {
            $rules[] = $this->filterRule()->except($this->protectedFromAllow());
        }
        if ($this->attributes->names !== []) {
            $rules[] = $this->filterRule(...$this->attributes->names);
        }

        return $rules;
    }

    public function confidential(): ConfidentialAccessRule
    {
        return $this->effect === Effect::Allow
            ? ConfidentialAccessRule::allow(
                $this->subject,
                ...$this->attributes->names,
            )
            : ConfidentialAccessRule::deny(
                $this->subject,
                ...$this->attributes->names,
            );
    }

    private function filterRule(string ...$names): FilterAccessRule
    {
        return $this->effect === Effect::Allow
            ? FilterAccessRule::allow(
                $this->subject,
                ...$names,
            )
            : FilterAccessRule::deny(
                $this->subject,
                ...$names,
            );
    }

    /**
     * @return list<AttributeRule>
     */
    private function attributeRules(AttributeAccess $access): array
    {
        $rules = [];

        foreach ($this->scope->targets as $target) {
            if ($this->attributes->isEvery) {
                $rules[] = new AttributeRule(
                    $this->effect,
                    $this->subject,
                    $this->entries->named($target),
                    [],
                    $access,
                    exceptAttributes: $this->protectedFromAllow(),
                );
            }

            if ($this->attributes->names !== []) {
                $rules[] = new AttributeRule(
                    $this->effect,
                    $this->subject,
                    $this->entries->named($target),
                    $this->attributes->names,
                    $access,
                );
            }
        }

        return $rules;
    }

    /**
     * @return list<string>
     */
    private function protectedFromAllow(): array
    {
        return $this->effect === Effect::Allow
            ? $this->attributes->protectedNames
            : [];
    }
}
