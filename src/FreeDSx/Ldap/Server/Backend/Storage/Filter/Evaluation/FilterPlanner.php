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

use FreeDSx\Ldap\Schema\Matching\CanonicalIndexKeyInterface;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\GreaterThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\LessThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Search\Filter\OrFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use Closure;

use function is_string;
use function spl_object_id;

/**
 * What each filter item needs before an entry can be tested against it, decided once per filter.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class FilterPlanner
{
    public function __construct(
        private AssertionPreconditions $preconditions,
        private ItemRules $rules,
        private EqualityComparatorResolver $equalityResolver,
    ) {}

    /**
     * Whether a presence item names a recognized description, else it is Undefined.
     */
    public function presence(PresentFilter $filter): bool
    {
        return $this->preconditions->attributeIsRecognized($filter);
    }

    /**
     * The assertion's canonical key, true when its rule compares without one, or false when the item is Undefined.
     */
    public function equality(EqualityFilter|ApproximateFilter $filter): string|bool
    {
        $isUndefined = !$this->preconditions->attributeIsRecognized($filter)
            || !$this->preconditions->assertionIsValid($filter);

        if ($isUndefined) {
            return false;
        }
        $comparator = $this->equalityResolver->for($filter->getAttribute());

        return $comparator instanceof CanonicalIndexKeyInterface
            ? $comparator->indexKey($filter->getValue()) ?? true
            : true;
    }

    /**
     * The equality rule the values under a description are compared with.
     */
    public function equalityRule(string $description): MatchingRuleComparatorInterface
    {
        return $this->equalityResolver->for($description);
    }

    /**
     * The SUBSTR rule a substring item applies, or false when the item is Undefined.
     */
    public function substring(SubstringFilter $filter): string|false
    {
        if (!$this->preconditions->attributeIsRecognized($filter)) {
            return false;
        }

        // RFC 4511 4.5.1.7: the rule a substring item applies is the type's SUBSTR, so a type declaring none has
        // no way to answer the assertion and the item is Undefined.
        return $this->rules->substringRuleOid($filter->getAttribute()) ?? false;
    }

    public function substringAssertion(
        SubstringFilter $filter,
        string $ruleOid,
    ): PreparedSubstring {
        return $this->rules->prepareSubstring(
            $filter,
            $ruleOid,
        );
    }

    /**
     * Whether an ordered item can be answered, else it is Undefined.
     */
    public function ordering(GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter): bool
    {
        return $this->preconditions->attributeIsRecognized($filter)
            && $this->preconditions->assertionSyntaxIsValid($filter);
    }

    public function orderingComparator(
        GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter,
    ): MatchingRuleComparatorInterface {
        return $this->rules->orderingComparator($filter->getAttribute());
    }

    /**
     * The rule's matcher, or false when the item is Undefined because the rule cannot be applied or the value is invalid.
     *
     * @return (Closure(string, string): bool)|false
     */
    public function matcher(MatchingRuleFilter $filter): Closure|false
    {
        if (!$this->preconditions->attributeIsRecognized($filter)) {
            return false;
        }

        // RFC 4511 4.5.1.7: an unrecognized rule makes the item Undefined, and a server must not answer with an error.
        $matcher = $this->rules->ruleMatcher(
            $filter->getMatchingRule(),
            $filter->getAttribute(),
        );

        if ($matcher === null || !$this->preconditions->ruleAssertionIsValid($filter)) {
            return false;
        }

        return $matcher;
    }

    /**
     * Equality items that share a description and a canonical rule merge into one set of keys, reusing those planned.
     */
    public function grouping(
        FilterPlan $plan,
        OrFilter $filter,
    ): OrGrouping {
        $children = $filter->get();
        $asserted = [];

        foreach ($children as $child) {
            if ($child instanceof EqualityFilter || $child instanceof ApproximateFilter) {
                $description = $child->getAttribute();
                $asserted[$description] = ($asserted[$description] ?? 0) + 1;
            }
        }
        $keySets = [];
        $ungrouped = [];

        foreach ($children as $child) {
            $isShared = ($child instanceof EqualityFilter || $child instanceof ApproximateFilter)
                && $asserted[$child->getAttribute()] > 1;
            $key = $isShared
                ? $plan->equalities[spl_object_id($child)] ?? $this->equality($child)
                : false;

            if (!is_string($key)) {
                $ungrouped[] = $child;

                continue;
            }
            $keySets[$child->getAttribute()][$key] = true;
        }

        // An OR with nothing to group keeps the filter's own children, which are shared rather than copied.
        return new OrGrouping(
            $keySets,
            $keySets === [] ? $children : $ungrouped,
        );
    }
}
