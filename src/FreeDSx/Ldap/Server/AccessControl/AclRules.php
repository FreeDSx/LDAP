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

namespace FreeDSx\Ldap\Server\AccessControl;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;

use function array_values;
use function count;

/**
 * The rules an access policy decides by, each kind in a list of its own.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AclRules
{
    /**
     * @param OperationRuleInterface[] $operations Evaluated in order; first match wins, per changed attribute for a Modify.
     * @param AttributeRule[] $attributes Evaluated per attribute in order; first match wins.
     * @param ControlRule[] $controls Evaluated per control in order; first match wins.
     * @param ExtendedOperationRule[] $extendedOps Evaluated per extended operation in order; first match wins.
     * @param ConfidentialAccessRule[] $confidential Evaluated per confidential attribute in order; first match wins.
     * @param RelocationRule[] $relocations Evaluated per container and direction in order; first match wins.
     * @param FilterAccessRule[] $filters Evaluated per filter attribute in order; first match wins.
     * @param list<SubjectMatcherInterface> $administrators The stored administrators the rules were completed with.
     */
    private function __construct(
        private array $operations = [],
        private array $attributes = [],
        private array $controls = [],
        private array $extendedOps = [],
        private array $confidential = [],
        private array $relocations = [],
        private array $filters = [],
        private array $administrators = [],
    ) {}

    /**
     * @param OperationRuleInterface[] $operations
     * @param AttributeRule[] $attributes
     * @param ControlRule[] $controls
     * @param ExtendedOperationRule[] $extendedOps
     * @param ConfidentialAccessRule[] $confidential
     * @param RelocationRule[] $relocations
     * @param FilterAccessRule[] $filters
     */
    public static function fromEmpty(
        array $operations = [],
        array $attributes = [],
        array $controls = [],
        array $extendedOps = [],
        array $confidential = [],
        array $relocations = [],
        array $filters = [],
    ): self {
        return new self(
            $operations,
            $attributes,
            $controls,
            $extendedOps,
            $confidential,
            $relocations,
            $filters,
        );
    }

    /**
     * @return OperationRuleInterface[]
     */
    public function getOperationRules(): array
    {
        return $this->operations;
    }

    /**
     * @return AttributeRule[]
     */
    public function getAttributeRules(): array
    {
        return $this->attributes;
    }

    /**
     * @return ControlRule[]
     */
    public function getControlRules(): array
    {
        return $this->controls;
    }

    /**
     * @return ExtendedOperationRule[]
     */
    public function getExtendedOperationRules(): array
    {
        return $this->extendedOps;
    }

    /**
     * @return ConfidentialAccessRule[]
     */
    public function getConfidentialAccessRules(): array
    {
        return $this->confidential;
    }

    /**
     * @return RelocationRule[]
     */
    public function getRelocationRules(): array
    {
        return $this->relocations;
    }

    /**
     * @return FilterAccessRule[]
     */
    public function getFilterAccessRules(): array
    {
        return $this->filters;
    }

    /**
     * The stored administrators the rules were completed with, none before a server does so.
     *
     * @return list<SubjectMatcherInterface>
     */
    public function getAdministrators(): array
    {
        return $this->administrators;
    }

    /**
     * Records the stored administrators the rules were completed with.
     */
    public function replaceAdministrators(SubjectMatcherInterface ...$administrators): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            array_values($administrators),
        );
    }

    /**
     * Prepend rules, each to the list of its kind, so they match ahead of anything already present.
     *
     * @throws InvalidArgumentException when a rule is of a kind no list holds
     */
    public function prepend(AclRuleInterface ...$rules): self
    {
        $first = self::sorted(array_values($rules));

        return new self(
            [...$first->operations, ...$this->operations],
            [...$first->attributes, ...$this->attributes],
            [...$first->controls, ...$this->controls],
            [...$first->extendedOps, ...$this->extendedOps],
            [...$first->confidential, ...$this->confidential],
            [...$first->relocations, ...$this->relocations],
            [...$first->filters, ...$this->filters],
            $this->administrators,
        );
    }

    /**
     * The rules filed into the lists of their kinds, keeping their order within each.
     *
     * @param list<AclRuleInterface> $rules
     *
     * @throws InvalidArgumentException when a rule is of a kind no list holds
     */
    private static function sorted(array $rules): self
    {
        $sorted = self::fromEmpty(
            self::ofKind(
                $rules,
                OperationRuleInterface::class,
            ),
            self::ofKind(
                $rules,
                AttributeRule::class,
            ),
            self::ofKind(
                $rules,
                ControlRule::class,
            ),
            self::ofKind(
                $rules,
                ExtendedOperationRule::class,
            ),
            self::ofKind(
                $rules,
                ConfidentialAccessRule::class,
            ),
            self::ofKind(
                $rules,
                RelocationRule::class,
            ),
            self::ofKind(
                $rules,
                FilterAccessRule::class,
            ),
        );

        // Each rule class is of one kind, so a rule missing from every list is of a kind none holds.
        if ($sorted->ruleCount() !== count($rules)) {
            throw new InvalidArgumentException('No rule list holds one of the rules given.');
        }

        return $sorted;
    }

    private function ruleCount(): int
    {
        return count($this->operations)
            + count($this->attributes)
            + count($this->controls)
            + count($this->extendedOps)
            + count($this->confidential)
            + count($this->relocations)
            + count($this->filters);
    }

    /**
     * @template T of AclRuleInterface
     *
     * @param list<AclRuleInterface> $rules
     * @param class-string<T> $kind
     *
     * @return list<T>
     */
    private static function ofKind(
        array $rules,
        string $kind,
    ): array {
        $ofKind = [];

        foreach ($rules as $rule) {
            if ($rule instanceof $kind) {
                $ofKind[] = $rule;
            }
        }

        return $ofKind;
    }
}
