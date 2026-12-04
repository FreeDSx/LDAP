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
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\IntegerComparator;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;
use Closure;
use WeakMap;

use function array_values;
use function strtolower;

/**
 * Which comparator or matcher a substring, ordering or extensible match item applies, resolved from the schema.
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
     * The matcher each named rule applies, with false for a rule that cannot be applied.
     *
     * @var BoundedMemo<string, (Closure(string, string): bool)|false>
     */
    private BoundedMemo $ruleMatchers;

    /**
     * The equality matcher of each comparator, shared by every item it applies to however the item spells its rule or type.
     *
     * @var WeakMap<MatchingRuleComparatorInterface, Closure(string, string): bool>
     */
    private WeakMap $equalsMatchers;

    /**
     * The less-than matcher of each ordering comparator, shared by every item it applies to.
     *
     * @var WeakMap<MatchingRuleComparatorInterface, Closure(string, string): bool>
     */
    private WeakMap $lessThanMatchers;

    public function __construct(
        private Schema $schema,
        private EqualityComparatorResolver $equalityResolver,
        private CaseIgnoreComparator $defaultComparator,
        private IntegerComparator $integerComparator,
        private BitMaskComparator $bitAndComparator,
        private BitMaskComparator $bitOrComparator,
    ) {
        // Assigned first, as the rule matchers below read them.
        $this->equalsMatchers = new WeakMap();
        $this->lessThanMatchers = new WeakMap();
        $this->substringRules = new BoundedMemo(
            self::MAX_REMEMBERED_DESCRIPTIONS,
            MemoScope::Process,
            fn(string $description): string|false => $this->schema->getSubstringRuleOid(
                Attribute::normalizeName($description),
            ) ?? false,
        );
        $this->ruleMatchers = new BoundedMemo(
            self::MAX_REMEMBERED_RULES,
            MemoScope::Process,
            fn(string $rule): Closure|false => $this->namedRuleMatcher($rule) ?? false,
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

    public function prepareSubstring(
        SubstringFilter $filter,
        string $ruleOid,
    ): PreparedSubstring {
        return new PreparedSubstring(
            $this->schema->getComparator($ruleOid) ?? $this->defaultComparator,
            new SubstringAssertion(
                initial: $filter->getStartsWith(),
                any: array_values($filter->getContains()),
                final: $filter->getEndsWith(),
            ),
        );
    }

    /**
     * Implementations disagree on whether a missing rule is undefined, so the permissive reading is taken.
     */
    public function orderingComparator(string $attrName): MatchingRuleComparatorInterface
    {
        if ($this->schema->getAttributeType($attrName) === null) {
            return $this->defaultComparator;
        }

        // An explicit, registered ordering rule wins
        $orderingOid = $this->schema->getOrderingRuleOid($attrName);
        $comparator = $orderingOid !== null
            ? $this->schema->getComparator($orderingOid)
            : null;

        if ($comparator !== null) {
            return $comparator;
        }

        // Otherwise infer numeric ordering from an INTEGER syntax, else order as a string.
        return $this->schema->getSyntaxOid($attrName) === SyntaxOid::OID_INTEGER
            ? $this->integerComparator
            : $this->defaultComparator;
    }

    /**
     * Resolve the assertion for a rule or null when the rule cannot be applied, so the item is Undefined.
     *
     * @return null|(Closure(string, string): bool)
     */
    public function ruleMatcher(
        ?string $rule,
        ?string $attribute,
    ): ?Closure {
        // RFC 4511 4.5.1.7.7: an absent matchingRule means the EQUALITY rule of the attribute type.
        if ($rule === null) {
            $comparator = $attribute !== null
                ? $this->equalityResolver->for($attribute)
                : $this->defaultComparator;

            return $this->equalsMatcher($comparator);
        }
        $matcher = $this->ruleMatchers->for($rule);

        return $matcher === false
            ? null
            : $matcher;
    }

    /**
     * @return Closure(string, string): bool
     */
    private function equalsMatcher(MatchingRuleComparatorInterface $comparator): Closure
    {
        return $this->equalsMatchers[$comparator] ??= $comparator->equals(...);
    }

    /**
     * @return null|(Closure(string, string): bool)
     */
    private function namedRuleMatcher(string $rule): ?Closure
    {
        $schemaComparator = $this->schema->getComparator($rule);

        if ($schemaComparator !== null) {
            return $this->schemaRuleMatcher(
                $rule,
                $schemaComparator,
            );
        }

        return match ($rule) {
            MatchingRuleOid::OID_CASE_IGNORE_MATCH => static fn(
                string $v,
                string $a,
            ): bool => strtolower($v) === strtolower($a),
            MatchingRuleOid::OID_CASE_EXACT_MATCH => static fn(
                string $v,
                string $a,
            ): bool => $v === $a,
            MatchingRuleOid::OID_BIT_AND_MATCH => $this->equalsMatcher($this->bitAndComparator),
            MatchingRuleOid::OID_BIT_OR_MATCH => $this->equalsMatcher($this->bitOrComparator),
            default => null,
        };
    }

    /**
     * @return null|(Closure(string, string): bool)
     */
    private function schemaRuleMatcher(
        string $rule,
        MatchingRuleComparatorInterface $comparator,
    ): ?Closure {
        if ($this->schema->isSubstringRule($rule)) {
            return null;
        }

        // RFC 4517: an ordering rule is TRUE when the attribute value is less than the assertion value.
        if ($this->schema->isOrderingRule($rule)) {
            return $this->lessThanMatchers[$comparator] ??= static fn(
                string $value,
                string $assertion,
            ): bool => $comparator->compare(
                $value,
                $assertion,
            ) < 0;
        }

        return $this->equalsMatcher($comparator);
    }
}
