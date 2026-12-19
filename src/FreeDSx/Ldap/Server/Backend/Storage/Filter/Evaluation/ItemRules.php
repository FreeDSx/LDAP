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

namespace FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Matching\Comparator\BitMaskComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseExactComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\IntegerComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\OctetStringComparator;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;
use WeakMap;

use function array_values;

/**
 * Which comparator a substring, ordering or extensible match item applies, resolved from the schema.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ItemRules
{
    private const MAX_REMEMBERED_DESCRIPTIONS = 1024;

    private const MAX_REMEMBERED_RULES = 256;

    /**
     * The SUBSTR rule OID each description's type resolves to, with false standing for a type that declares none.
     *
     * @var BoundedMemo<string, string|false>
     */
    private BoundedMemo $substringRules;

    /**
     * What each named rule applies, with false for a rule that cannot be applied.
     *
     * @var BoundedMemo<string, ExtensibleRule|false>
     */
    private BoundedMemo $extensibleRules;

    /**
     * The rule of each equality comparator an item naming no rule applies, shared however the item spells its type.
     *
     * @var WeakMap<MatchingRuleComparatorInterface, ExtensibleRule>
     */
    private WeakMap $equalityRules;

    public function __construct(
        private Schema $schema,
        private EqualityComparatorResolver $equalityResolver,
        private CaseIgnoreComparator $defaultComparator,
        private CaseExactComparator $caseExactComparator,
        private IntegerComparator $integerComparator,
        private BitMaskComparator $bitAndComparator,
        private BitMaskComparator $bitOrComparator,
        private OctetStringComparator $octetComparator = new OctetStringComparator(),
    ) {
        $this->equalityRules = new WeakMap();
        $this->substringRules = new BoundedMemo(
            self::MAX_REMEMBERED_DESCRIPTIONS,
            MemoScope::Process,
            fn(string $description): string|false => $this->schema->getSubstringRuleOid(
                Attribute::normalizeName($description),
            ) ?? false,
        );
        $this->extensibleRules = new BoundedMemo(
            self::MAX_REMEMBERED_RULES,
            MemoScope::Process,
            fn(string $rule): ExtensibleRule|false => $this->namedRule($rule) ?? false,
        );
    }

    /**
     * The SUBSTR rule the description's type resolves to, or null when it declares none.
     */
    public function substringRuleOid(string $description): ?string
    {
        $ruleOid = $this->substringRules->for($description);

        return $ruleOid === false
            ? null
            : $ruleOid;
    }

    public function substringRule(string $ruleOid): MatchingRuleComparatorInterface
    {
        return $this->schema->getComparator($ruleOid) ?? $this->defaultComparator;
    }

    public function substringAssertion(SubstringFilter $filter): SubstringAssertion
    {
        return new SubstringAssertion(
            initial: $filter->getStartsWith(),
            any: array_values($filter->getContains()),
            final: $filter->getEndsWith(),
        );
    }

    /**
     * Implementations disagree on whether a missing rule is undefined, so the permissive reading is taken.
     */
    public function orderingComparator(string $description): MatchingRuleComparatorInterface
    {
        // The schema answers for the type, and options are not part of it.
        $type = Attribute::normalizeName($description);

        if ($this->schema->getAttributeType($type) === null) {
            return $this->defaultComparator;
        }

        // An explicit, registered ordering rule wins
        $orderingOid = $this->schema->getOrderingRuleOid($type);
        $comparator = $orderingOid !== null
            ? $this->schema->getComparator($orderingOid)
            : null;

        if ($comparator !== null) {
            return $comparator;
        }

        // A type with no ordering rule orders numerically for INTEGER, by octets for binary data, else as text.
        return match (true) {
            $this->schema->getSyntaxOid($type) === SyntaxOid::OID_INTEGER => $this->integerComparator,
            $this->schema->hasBinarySyntax($type) => $this->octetComparator,
            default => $this->defaultComparator,
        };
    }

    /**
     * The rule an extensible match item applies, or null when it cannot be applied and the item is Undefined.
     */
    public function extensibleRule(
        ?string $rule,
        ?string $attribute,
    ): ?ExtensibleRule {
        // RFC 4511 4.5.1.7.7: an absent matchingRule means the EQUALITY rule of the attribute type.
        if ($rule === null) {
            $comparator = $attribute !== null
                ? $this->equalityResolver->for($attribute)
                : $this->defaultComparator;

            return $this->equalityRules[$comparator] ??= new ExtensibleRule(
                $comparator,
                isOrdering: false,
            );
        }
        $resolved = $this->extensibleRules->for($rule);

        return $resolved === false
            ? null
            : $resolved;
    }

    private function namedRule(string $rule): ?ExtensibleRule
    {
        $schemaComparator = $this->schema->getComparator($rule);

        if ($schemaComparator !== null) {
            return $this->schemaRule(
                $rule,
                $schemaComparator,
            );
        }

        $comparator = match ($rule) {
            MatchingRuleOid::OID_CASE_IGNORE_MATCH => $this->defaultComparator,
            MatchingRuleOid::OID_CASE_EXACT_MATCH => $this->caseExactComparator,
            MatchingRuleOid::OID_BIT_AND_MATCH => $this->bitAndComparator,
            MatchingRuleOid::OID_BIT_OR_MATCH => $this->bitOrComparator,
            default => null,
        };

        return $comparator === null
            ? null
            : new ExtensibleRule(
                $comparator,
                isOrdering: false,
            );
    }

    private function schemaRule(
        string $rule,
        MatchingRuleComparatorInterface $comparator,
    ): ?ExtensibleRule {
        if ($this->schema->isSubstringRule($rule)) {
            return null;
        }

        return new ExtensibleRule(
            $comparator,
            isOrdering: $this->schema->isOrderingRule($rule),
        );
    }
}
