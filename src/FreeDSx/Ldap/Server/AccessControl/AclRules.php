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
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Preset\AclPresetInterface;
use FreeDSx\Ldap\Server\AccessControl\Preset\FullAccess;
use FreeDSx\Ldap\Server\AccessControl\Preset\GeneratedEntryAccess;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\BuiltInRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;

use function array_values;
use function count;

/**
 * The rule sets and defaults that configure {@see RuleBasedAccessControl}.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class AclRules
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
     * A blank ruleset to build up with presets and rules; anything left unmatched is denied.
     *
     * Unlike default() it adds no credential protection, so any userPassword rule is yours to add.
     *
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
     * Discards every operation rule already present, including any the default installed.
     */
    public function replaceOperationRules(OperationRuleInterface ...$operations): self
    {
        return new self(
            $operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Discards every attribute rule already present, including the credential protection of the default.
     */
    public function replaceAttributeRules(AttributeRule ...$attributes): self
    {
        return new self(
            $this->operations,
            $attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Discards every control rule already present, including any the default installed.
     */
    public function replaceControlRules(ControlRule ...$controls): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Discards every extended operation rule already present, including any the default installed.
     */
    public function replaceExtendedOperationRules(ExtendedOperationRule ...$extendedOps): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $extendedOps,
            $this->confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Rules gating reads of schema attributes marked X-CONFIDENTIAL; nothing may read them without a grant.
     *
     * Discards every confidential rule already present.
     */
    public function replaceConfidentialAccess(ConfidentialAccessRule ...$confidential): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $confidential,
            $this->relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Rules gating whether entries may leave or arrive in a container, consulted only when a move changes the parent.
     *
     * Discards every relocation rule already present.
     */
    public function replaceRelocationRules(RelocationRule ...$relocations): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $relocations,
            $this->filters,
            $this->administrators,
        );
    }

    /**
     * Rules gating which attributes may be named in a search filter; anything unmatched stays filterable.
     *
     * Discards every filter rule already present.
     */
    public function replaceFilterAccess(FilterAccessRule ...$filters): self
    {
        return new self(
            $this->operations,
            $this->attributes,
            $this->controls,
            $this->extendedOps,
            $this->confidential,
            $this->relocations,
            $filters,
            $this->administrators,
        );
    }

    /**
     * Records the stored administrators the rules were completed with.
     *
     * @internal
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
     * Append rules, each to the list of its kind, so anything already present matches first.
     *
     * @throws InvalidArgumentException when a rule is of a kind no list holds
     */
    public function append(AclRuleInterface ...$rules): self
    {
        return self::joined(
            $this,
            self::sorted(array_values($rules)),
            $this->administrators,
        );
    }

    /**
     * Prepend rules, each to the list of its kind, so they match ahead of anything already present.
     *
     * @throws InvalidArgumentException when a rule is of a kind no list holds
     */
    public function prepend(AclRuleInterface ...$rules): self
    {
        return self::joined(
            self::sorted(array_values($rules)),
            $this,
            $this->administrators,
        );
    }

    /**
     * Apply presets in order, each building on the rules the one before it left.
     */
    public function with(AclPresetInterface ...$presets): self
    {
        $rules = $this;

        foreach ($presets as $preset) {
            $rules = $preset->applyTo($rules);
        }

        return $rules;
    }

    /**
     * The default rules, where reads are open to authenticated identities and writes require a grant.
     *
     * @see RulePresets
     */
    public static function default(): self
    {
        $administrators = Subject::administrators();
        $rules = self::fromEmpty(
            operations: [
                OperationRule::allow(
                    Subject::authenticated(),
                    new AnyTargetMatcher(),
                    OperationType::Search,
                    OperationType::Compare,
                )->named(BuiltInRule::AuthenticatedReads->value),
            ],
        );

        // The replica grants come after the credential protection, whose deny on the lock would otherwise come first.
        return $rules->with(
            new FullAccess(
                $administrators,
                name: BuiltInRule::Administrators->value,
            ),
            GeneratedEntryAccess::monitor(
                $administrators,
                BuiltInRule::MonitorAccess->value,
            ),
            RulePresets::credentialProtection(),
            RulePresets::replicaGrants(),
        );
    }

    /**
     * Each list of the first rule set followed by the same list of the second, under the given administrators.
     *
     * @param list<SubjectMatcherInterface> $administrators
     */
    private static function joined(
        self $first,
        self $second,
        array $administrators,
    ): self {
        return new self(
            [...$first->operations, ...$second->operations],
            [...$first->attributes, ...$second->attributes],
            [...$first->controls, ...$second->controls],
            [...$first->extendedOps, ...$second->extendedOps],
            [...$first->confidential, ...$second->confidential],
            [...$first->relocations, ...$second->relocations],
            [...$first->filters, ...$second->filters],
            $administrators,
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
