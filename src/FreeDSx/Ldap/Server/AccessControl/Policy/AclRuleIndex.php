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

use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRuleInterface;

use function array_filter;
use function array_values;
use function in_array;

/**
 * Attribute and operation rules grouped by what they select.
 *
 * @internal
 */
readonly class AclRuleIndex
{
    /**
     * @param array<string, array<string, list<AttributeRule>>> $namedAttributeRules Keyed by access case, then name.
     * @param array<string, list<AttributeRule>> $anyAttributeRules Rules naming no attribute, keyed by access case.
     * @param array<string, list<OperationRuleInterface>> $operationRules Keyed by the operation type each decides whole.
     * @param list<OperationRuleInterface> $modifyRules The rules that could decide a Modify of some attribute, in order.
     */
    private function __construct(
        private array $namedAttributeRules,
        private array $anyAttributeRules,
        private array $operationRules,
        private array $modifyRules,
    ) {}

    public static function of(AclRules $rules): self
    {
        $named = [];
        $any = [];
        $operations = [];

        foreach (AttributeAccess::cases() as $access) {
            $applicable = array_values(array_filter(
                $rules->getAttributeRules(),
                static fn(AttributeRule $rule): bool => $rule->getAccess()->includes($access),
            ));
            $named[$access->name] = self::byName($applicable);
            $any[$access->name] = self::naming(
                $applicable,
                null,
            );
        }

        foreach (OperationType::cases() as $operation) {
            $operations[$operation->value] = array_values(array_filter(
                $rules->getOperationRules(),
                static fn(OperationRuleInterface $rule): bool => $rule->decides($operation),
            ));
        }

        return new self(
            $named,
            $any,
            $operations,
            array_values($rules->getOperationRules()),
        );
    }

    /**
     * Every operation rule in order, as each says which changed attributes it covers and one taking no part covers none.
     *
     * @return list<OperationRuleInterface>
     */
    public function modifyRules(): array
    {
        return $this->modifyRules;
    }

    /**
     * The rules that could decide this access to an attribute, by its lowercased base name.
     *
     * @return list<AttributeRule>
     */
    public function attributeRules(
        AttributeAccess $access,
        string $attributeName,
    ): array {
        return $this->namedAttributeRules[$access->name][$attributeName]
            ?? $this->anyAttributeRules[$access->name];
    }

    /**
     * @return list<OperationRuleInterface>
     */
    public function operationRules(OperationType $operation): array
    {
        return $this->operationRules[$operation->value];
    }

    /**
     * @param list<AttributeRule> $rules
     *
     * @return array<string, list<AttributeRule>>
     */
    private static function byName(array $rules): array
    {
        $byName = [];

        foreach ($rules as $rule) {
            // A name some rule leaves out has different rules than a name no rule mentions.
            foreach ([...$rule->getAttributes(), ...$rule->getExceptAttributes()] as $name) {
                $byName[$name] ??= self::naming(
                    $rules,
                    $name,
                );
            }
        }

        return $byName;
    }

    /**
     * The rules applying to one name, or to a name none of them mentions when null.
     *
     * @param list<AttributeRule> $rules
     *
     * @return list<AttributeRule>
     */
    private static function naming(
        array $rules,
        ?string $name,
    ): array {
        return array_values(array_filter(
            $rules,
            static fn(AttributeRule $rule): bool => self::appliesTo(
                $rule,
                $name,
            ),
        ));
    }

    private static function appliesTo(
        AttributeRule $rule,
        ?string $name,
    ): bool {
        $isNamed = $name !== null && in_array(
            $name,
            $rule->getAttributes(),
            true,
        );
        $isExcepted = $name !== null && in_array(
            $name,
            $rule->getExceptAttributes(),
            true,
        );

        return $isNamed || ($rule->getAttributes() === [] && !$isExcepted);
    }
}
