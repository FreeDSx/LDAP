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

            foreach ($this->namedParts() as [$names, $reachesCredentials]) {
                $rules[] = new AttributeModifyRule(
                    $this->effect,
                    $this->subject,
                    $this->entries->forOperation(
                        $target,
                        $reachesCredentials,
                    ),
                    $names,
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
        $names = $this->attributes->named();
        $rules = [];

        if ($this->attributes->isEvery) {
            $rules[] = $this->filterRule()->except($this->protectedFromAllow());
        }
        if ($names !== []) {
            $rules[] = $this->filterRule(...$names);
        }

        return $rules;
    }

    public function confidential(): ConfidentialAccessRule
    {
        $names = $this->attributes->named();

        return $this->effect === Effect::Allow
            ? ConfidentialAccessRule::allow(
                $this->subject,
                ...$names,
            )
            : ConfidentialAccessRule::deny(
                $this->subject,
                ...$names,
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
        $isWrite = $access !== AttributeAccess::Read;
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

            foreach ($this->namedParts() as [$names, $reachesCredentials]) {
                $rules[] = new AttributeRule(
                    $this->effect,
                    $this->subject,
                    $isWrite && $reachesCredentials
                        ? $this->entries->forCredentials($target)
                        : $this->entries->named($target),
                    $names,
                    $access,
                );
            }
        }

        return $rules;
    }

    /**
     * @return list<array{non-empty-list<string>, bool}>
     */
    private function namedParts(): array
    {
        $parts = [];

        if ($this->attributes->ordinary !== []) {
            $parts[] = [$this->attributes->ordinary, false];
        }
        if ($this->attributes->protected !== []) {
            $parts[] = [$this->attributes->protected, true];
        }

        return $parts;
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
