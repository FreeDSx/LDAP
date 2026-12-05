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

namespace FreeDSx\Ldap\Server\Backend\Storage\Filter;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Matching\CanonicalIndexKeyInterface;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\GreaterThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\LessThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Search\Filter\NotFilter;
use FreeDSx\Ldap\Search\Filter\OrFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\AssertionPreconditions;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\EntryValueSelector;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\ExtensibleRule;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\FilterEvaluation;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\FilterPlan;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\FilterPlanner;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation\OrGrouping;
use WeakMap;

use function array_merge;
use function count;
use function is_string;
use function spl_object_id;

/**
 * Pure-PHP FilterEvaluatorInterface using RFC 4511 §4.5.1 three-valued logic.
 *
 * Note: A filter must not be changed once it has been evaluated, as what its items need is planned once per filter.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class FilterEvaluator implements FilterEvaluatorInterface
{
    /**
     * The plan of each filter being evaluated, kept by the filter itself and dropped with it.
     *
     * @var WeakMap<FilterInterface, FilterPlan>
     */
    private WeakMap $plans;

    public function __construct(
        private AssertionPreconditions $preconditions,
        private FilterPlanner $planner,
        private EntryValueSelector $selector,
    ) {
        $this->plans = new WeakMap();
    }

    public function evaluate(
        Entry $entry,
        FilterInterface $filter,
    ): bool {
        $evaluation = new FilterEvaluation(
            $entry,
            $this->plans[$filter] ??= new FilterPlan(),
        );

        $result = $this->evaluateFilter(
            $evaluation,
            $filter,
        );

        return $result === FilterResult::True;
    }

    /**
     * The same preconditions evaluation applies, asked without an entry so a caller can answer each cause its own way.
     */
    public function undefinedCause(FilterInterface $filter): ?UndefinedCause
    {
        return $this->preconditions->undefinedCause($filter);
    }

    private function evaluateFilter(
        FilterEvaluation $evaluation,
        FilterInterface $filter,
    ): FilterResult {
        return match (true) {
            $filter instanceof AndFilter => $this->evaluateAnd(
                $evaluation,
                $filter,
            ),
            $filter instanceof OrFilter => $this->evaluateOr(
                $evaluation,
                $filter,
            ),
            $filter instanceof NotFilter => $this->evaluateNot(
                $evaluation,
                $filter,
            ),
            $filter instanceof PresentFilter => $this->evaluatePresent(
                $evaluation,
                $filter,
            ),
            // RFC 4511 4.5.1.7.6: with no approximate rule implemented, an approximate item is treated as equality.
            $filter instanceof EqualityFilter,
            $filter instanceof ApproximateFilter => $this->evaluateEquality(
                $evaluation,
                $filter,
            ),
            $filter instanceof SubstringFilter => $this->evaluateSubstring(
                $evaluation,
                $filter,
            ),
            $filter instanceof GreaterThanOrEqualFilter,
            $filter instanceof LessThanOrEqualFilter => $this->evaluateOrdered(
                $evaluation,
                $filter,
            ),
            $filter instanceof MatchingRuleFilter => $this->evaluateMatchingRule(
                $evaluation,
                $filter,
            ),
            // The decoder produces only the kinds above, so any other is an error rather than an Undefined item.
            default => throw new OperationException(
                'Unrecognized filter type.',
                ResultCode::PROTOCOL_ERROR,
            ),
        };
    }

    private function evaluateAnd(
        FilterEvaluation $evaluation,
        AndFilter $filter,
    ): FilterResult {
        $hasUndefined = false;

        foreach ($filter->get() as $child) {
            $result = $this->evaluateFilter(
                $evaluation,
                $child,
            );
            if ($result === FilterResult::False) {
                return FilterResult::False;
            }
            if ($result === FilterResult::Undefined) {
                $hasUndefined = true;
            }
        }

        return $hasUndefined
            ? FilterResult::Undefined
            : FilterResult::True;
    }

    private function evaluateOr(
        FilterEvaluation $evaluation,
        OrFilter $filter,
    ): FilterResult {
        $grouping = $this->groupingOf(
            $evaluation->plan,
            $filter,
        );

        $holdsGroupedKey = $grouping !== null && $this->holdsAnyGroupedKey(
            $evaluation,
            $grouping,
        );

        if ($holdsGroupedKey) {
            return FilterResult::True;
        }
        $hasUndefined = false;

        foreach ($grouping->ungrouped ?? $filter->get() as $child) {
            $result = $this->evaluateFilter(
                $evaluation,
                $child,
            );
            if ($result === FilterResult::True) {
                return FilterResult::True;
            }
            if ($result === FilterResult::Undefined) {
                $hasUndefined = true;
            }
        }

        return $hasUndefined
            ? FilterResult::Undefined
            : FilterResult::False;
    }

    private function evaluateNot(
        FilterEvaluation $evaluation,
        NotFilter $filter,
    ): FilterResult {
        $result = $this->evaluateFilter(
            $evaluation,
            $filter->get(),
        );

        return match ($result) {
            FilterResult::True => FilterResult::False,
            FilterResult::False => FilterResult::True,
            FilterResult::Undefined => FilterResult::Undefined,
        };
    }

    private function evaluatePresent(
        FilterEvaluation $evaluation,
        PresentFilter $filter,
    ): FilterResult {
        $isRecognized = $evaluation->plan->recognized[spl_object_id($filter)] ??= $this->planner->presence($filter);

        if (!$isRecognized) {
            return FilterResult::Undefined;
        }

        // RFC 4511 4.5.1.7.5: true when the type or a subtype of it is present.
        $values = $this->valuesOf(
            $evaluation,
            $filter->getAttribute(),
        );

        return $values !== []
            ? FilterResult::True
            : FilterResult::False;
    }

    private function evaluateEquality(
        FilterEvaluation $evaluation,
        EqualityFilter|ApproximateFilter $filter,
    ): FilterResult {
        $prepared = $evaluation->plan->equalities[spl_object_id($filter)] ??= $this->planner->equality($filter);

        if ($prepared === false) {
            return FilterResult::Undefined;
        }
        $description = $filter->getAttribute();
        $values = $this->valuesOf(
            $evaluation,
            $description,
        );

        // A type the schema defines but the entry lacks is False; an undefined one was answered above.
        if ($values === []) {
            return FilterResult::False;
        }
        $comparator = $this->equalityRuleOf(
            $evaluation->plan,
            $description,
        );

        if (is_string($prepared) && $comparator instanceof CanonicalIndexKeyInterface) {
            $holdsKey = $this->holdsKey(
                $evaluation,
                $description,
                $prepared,
                $comparator,
            );

            return $holdsKey
                ? FilterResult::True
                : FilterResult::False;
        }

        // A first test against one value compares it as given: preparing the assertion would cost as much.
        if (!$prepared instanceof PreparedAssertionInterface) {
            $prepared = $prepared === true && count($values) === 1
                ? $comparator
                : $comparator->prepare($filter->getValue());
            $evaluation->plan->equalities[spl_object_id($filter)] = $prepared;
        }

        foreach ($values as $value) {
            $matches = $prepared instanceof PreparedAssertionInterface
                ? $prepared->matches($value)
                : $prepared->equals(
                    $value,
                    $filter->getValue(),
                );

            if ($matches) {
                return FilterResult::True;
            }
        }

        return FilterResult::False;
    }

    private function equalityRuleOf(
        FilterPlan $plan,
        string $description,
    ): MatchingRuleComparatorInterface {
        return $plan->equalityRules[$description] ??= $this->planner->equalityRule($description);
    }

    /**
     * Keys are computed until one matches, and kept for the entry only once every value has been keyed.
     */
    private function holdsKey(
        FilterEvaluation $evaluation,
        string $description,
        string $key,
        CanonicalIndexKeyInterface $comparator,
    ): bool {
        if (isset($evaluation->keys[$description])) {
            return isset($evaluation->keys[$description][$key]);
        }
        $keys = [];
        $values = $this->valuesOf(
            $evaluation,
            $description,
        );

        foreach ($values as $value) {
            $valueKey = $comparator->indexKey($value);

            if ($valueKey === $key) {
                return true;
            }
            if ($valueKey !== null) {
                $keys[$valueKey] = true;
            }
        }
        $evaluation->keys[$description] = $keys;

        return false;
    }

    private function holdsAnyGroupedKey(
        FilterEvaluation $evaluation,
        OrGrouping $grouping,
    ): bool {
        foreach ($grouping->keySets as $description => $keys) {
            $held = $evaluation->keys[$description] ?? $this->heldKeys(
                $evaluation,
                $description,
            );

            foreach ($held as $key => $_) {
                if (isset($keys[$key])) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The canonical keys of every value the description selects, under its equality rule.
     *
     * @return array<int|string, true>
     */
    private function heldKeys(
        FilterEvaluation $evaluation,
        string $description,
    ): array {
        $comparator = $this->equalityRuleOf(
            $evaluation->plan,
            $description,
        );

        if (!$comparator instanceof CanonicalIndexKeyInterface) {
            return $evaluation->keys[$description] = [];
        }
        $keys = [];
        $values = $this->valuesOf(
            $evaluation,
            $description,
        );

        foreach ($values as $value) {
            $key = $comparator->indexKey($value);

            if ($key !== null) {
                $keys[$key] = true;
            }
        }

        return $evaluation->keys[$description] = $keys;
    }

    /**
     * A filter evaluated only once never pays for grouping, which starts on an OR's second evaluation.
     */
    private function groupingOf(
        FilterPlan $plan,
        OrFilter $filter,
    ): ?OrGrouping {
        $id = spl_object_id($filter);
        $grouping = $plan->orGroups[$id] ?? null;

        if ($grouping === null) {
            $plan->orGroups[$id] = false;

            return null;
        }

        if ($grouping === false) {
            return $plan->orGroups[$id] = $this->planner->grouping(
                $plan,
                $filter,
            );
        }

        return $grouping;
    }

    private function evaluateSubstring(
        FilterEvaluation $evaluation,
        SubstringFilter $filter,
    ): FilterResult {
        $id = spl_object_id($filter);
        $plan = $evaluation->plan;

        $prepared = $plan->substrings[$id] ??= $this->planner->substring($filter);

        if ($prepared === false) {
            return FilterResult::Undefined;
        }

        $values = $this->valuesOf(
            $evaluation,
            $filter->getAttribute(),
        );

        // A type the schema defines but the entry lacks is False; an undefined one was answered above.
        if ($values === []) {
            return FilterResult::False;
        }

        if (!$prepared instanceof PreparedSubstringInterface) {
            $rule = $prepared instanceof MatchingRuleComparatorInterface
                ? $prepared
                : $this->planner->substringRule($prepared);
            $prepared = $plan->substrings[$id] = is_string($prepared) && count($values) === 1
                ? $rule
                : $rule->prepareSubstring($this->planner->substringAssertion($filter));
        }

        foreach ($values as $value) {
            $matches = $prepared instanceof PreparedSubstringInterface
                ? $prepared->matches($value)
                : $prepared->substringMatches(
                    $value,
                    $this->planner->substringAssertion($filter),
                );

            if ($matches) {
                return FilterResult::True;
            }
        }

        return FilterResult::False;
    }

    /**
     * Both ordered filters agree on everything but the direction of the final comparison.
     */
    private function evaluateOrdered(
        FilterEvaluation $evaluation,
        GreaterThanOrEqualFilter|LessThanOrEqualFilter $filter,
    ): FilterResult {
        $id = spl_object_id($filter);
        $plan = $evaluation->plan;
        /** @var PreparedAssertionInterface|MatchingRuleComparatorInterface|bool $assertion */
        $assertion = $plan->orderings[$id] ??= $this->planner->ordering($filter);

        if ($assertion === false) {
            return FilterResult::Undefined;
        }

        $values = $this->valuesOf(
            $evaluation,
            $filter->getAttribute(),
        );

        // A type the schema defines but the entry lacks is False; an undefined one was answered above.
        if ($values === []) {
            return FilterResult::False;
        }

        if (!$assertion instanceof PreparedAssertionInterface) {
            $comparator = $assertion instanceof MatchingRuleComparatorInterface
                ? $assertion
                : $this->planner->orderingComparator($filter);
            $assertion = $plan->orderings[$id] = $assertion === true && count($values) === 1
                ? $comparator
                : $comparator->prepare($filter->getValue());
        }

        $atLeast = $filter instanceof GreaterThanOrEqualFilter;

        foreach ($values as $value) {
            $cmp = $assertion instanceof PreparedAssertionInterface
                ? $assertion->compare($value)
                : $assertion->compare(
                    $value,
                    $filter->getValue(),
                );

            if ($atLeast ? $cmp >= 0 : $cmp <= 0) {
                return FilterResult::True;
            }
        }

        return FilterResult::False;
    }

    private function evaluateMatchingRule(
        FilterEvaluation $evaluation,
        MatchingRuleFilter $filter,
    ): FilterResult {
        $id = spl_object_id($filter);
        $plan = $evaluation->plan;
        $matcher = $plan->matchers[$id] ??= $this->planner->matcher($filter);

        if ($matcher === false) {
            return FilterResult::Undefined;
        }

        $values = $this->collectValuesToTest(
            $evaluation,
            $filter,
        );

        if ($values === []) {
            return FilterResult::False;
        }

        if ($matcher instanceof ExtensibleRule) {
            $matcher = $plan->matchers[$id] = $matcher->isTested || count($values) > 1
                ? $matcher->prepare($filter->getValue())
                : $matcher->tested;
        }

        foreach ($values as $value) {
            $matches = match (true) {
                $matcher instanceof PreparedAssertionInterface => $matcher->matches($value),
                // RFC 4517: an ordering rule is TRUE when the attribute value is less than the assertion value.
                $matcher->isOrdering => $matcher->comparator->compare(
                    $value,
                    $filter->getValue(),
                ) < 0,
                default => $matcher->comparator->equals(
                    $value,
                    $filter->getValue(),
                ),
            };

            if ($matches) {
                return FilterResult::True;
            }
        }

        return FilterResult::False;
    }

    /**
     * @return array<string>
     */
    private function collectValuesToTest(
        FilterEvaluation $evaluation,
        MatchingRuleFilter $filter,
    ): array {
        $filterAttributeName = $filter->getAttribute();
        $values = $filterAttributeName !== null
            ? $this->valuesOf(
                $evaluation,
                $filterAttributeName,
            )
            : $this->selector->allValues($evaluation);

        if ($filter->getUseDnAttributes()) {
            $values = array_merge(
                $values,
                $this->selector->dnValues(
                    $evaluation,
                    $filterAttributeName,
                ),
            );
        }

        return $values;
    }

    /**
     * The values a description selects from the entry, kept for each description the filter asserts on.
     *
     * @return array<string>
     */
    private function valuesOf(
        FilterEvaluation $evaluation,
        string $description,
    ): array {
        return $evaluation->values[$description] ??= $this->selector->select(
            $evaluation,
            $description,
        );
    }
}
