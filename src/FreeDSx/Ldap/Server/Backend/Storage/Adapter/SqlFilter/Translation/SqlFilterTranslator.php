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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filter\AttributeValueAssertionInterface;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\FilterAttributeInterface;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\GreaterThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\LessThanOrEqualFilter;
use FreeDSx\Ldap\Search\Filter\NotFilter;
use FreeDSx\Ldap\Search\Filter\OrFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShape;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterShapeKind;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\AttributeFilterSupport;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;

use function array_push;
use function array_unique;
use function array_values;
use function count;
use function explode;

use const PHP_INT_MAX;
use const SORT_STRING;

/**
 * Translates LDAP filter trees to SQL by coordinating leaf translators and boolean combinators.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SqlFilterTranslator implements FilterTranslatorInterface
{
    /**
     * The most leaves a filter is checked by in SQL, as each row's check costs more per leaf past about this many.
     */
    private const LEAF_BUDGET = 64;

    public function __construct(
        private AttributeContextInterface $attributeContext,
        private SidecarFilterSql $sidecar,
        private LeafFilterTranslator $leaves,
        private SubstringFilterTranslator $substrings,
    ) {}

    public function translate(
        FilterInterface $filter,
        ?int $namingContextId = null,
    ): ?SqlFilterResult {
        $result = $this->dispatch(
            $filter,
            $namingContextId,
            self::LEAF_BUDGET,
        );

        return $namingContextId === null
            ? $result
            : $result?->scopedTo($namingContextId);
    }

    private function supportFor(FilterInterface $filter): AttributeFilterSupport
    {
        $attribute = $filter instanceof FilterAttributeInterface
            ? $filter->getAttribute()
            : null;

        // RFC 4511 4.5.1.7: a malformed description leaves only its own item Undefined.
        if ($attribute !== null && !Attribute::isValidDescription($attribute)) {
            return AttributeFilterSupport::NeverMatches;
        }
        $conforms = !$filter instanceof AttributeValueAssertionInterface
            || $this->attributeContext->assertionValueConforms(
                $filter->getAttribute(),
                $filter->getValue(),
            );

        if (!$conforms) {
            return AttributeFilterSupport::NeverMatches;
        }

        // A substring item requires a SUBSTR rule on the asserted type.
        if ($filter instanceof SubstringFilter && !$this->attributeContext->hasSubstringRule($filter->getAttribute())) {
            return AttributeFilterSupport::NeverMatches;
        }

        // Stored types outside the schema answer presence and equality by their raw octets.
        if ($filter instanceof FilterAttributeInterface && $this->attributeContext->matchesByOctets($filter)) {
            return AttributeFilterSupport::Exact;
        }

        return $attribute === null
            ? AttributeFilterSupport::Exact
            : $this->attributeContext->filterSupport($attribute);
    }

    private function dispatch(
        FilterInterface $filter,
        ?int $namingContextId,
        int $budget,
    ): ?SqlFilterResult {
        $support = $this->supportFor($filter);

        if ($support === AttributeFilterSupport::NeedsEvaluator) {
            return null;
        }

        // Undefined for every entry; selects nothing and stays inexact for the evaluator to settle.
        if ($support === AttributeFilterSupport::NeverMatches) {
            return $this->matchesNothing(false);
        }

        return match (true) {
            $filter instanceof AndFilter => $this->translateAnd(
                $filter,
                $namingContextId,
                $budget,
            ),
            $filter instanceof OrFilter => $this->translateOr(
                $filter,
                $namingContextId,
                $budget,
            ),
            $filter instanceof NotFilter => $this->translateNot(
                $filter,
                $namingContextId,
                $budget,
            ),
            $filter instanceof PresentFilter => $this->leaves->translatePresent(
                $filter,
                $namingContextId,
            ),
            // RFC 4511 4.5.1.7.6: with no approximate rule implemented, approximate acts as equality.
            $filter instanceof EqualityFilter,
            $filter instanceof ApproximateFilter => $this->leaves->translateEquality(
                $filter,
                $namingContextId,
            ),
            $filter instanceof SubstringFilter => $this->substrings->translate(
                $filter,
                $namingContextId,
            ),
            $filter instanceof GreaterThanOrEqualFilter,
            $filter instanceof LessThanOrEqualFilter => $this->leaves->translateOrdered(
                $filter,
                $namingContextId,
            ),
            default => null,
        };
    }

    private function translateAnd(
        AndFilter $filter,
        ?int $namingContextId,
        int $budget,
    ): ?SqlFilterResult {
        $kept = [];
        $nothing = null;
        $isComplete = true;

        foreach (self::conjuncts($filter) as $child) {
            $result = $this->dispatch(
                $child,
                $namingContextId,
                $budget,
            );

            if ($result === null) {
                $isComplete = false;

                continue;
            }

            if ($result->shape->kind === FilterShapeKind::Nothing && $nothing?->isExact !== true) {
                $nothing = $result;
            }
            $kept[] = $result;
        }

        if ($nothing !== null) {
            return $nothing;
        }

        if ($kept === []) {
            return null;
        }
        $selection = AndArmSelection::within(
            SqlFilterComposite::deduplicateParameterless($kept),
            $budget,
        );
        $kept = $selection->arms;
        $isComplete = $isComplete && $selection->isComplete;

        if (count($kept) === 1 && $kept[0]->shape->kind !== FilterShapeKind::Any) {
            return $isComplete
                ? $kept[0]
                : $kept[0]->inexact();
        }

        return $this->withinBudget(
            SqlFilterComposite::combine(
                $kept,
                'AND',
                $isComplete,
            ),
            $budget,
        );
    }

    /**
     * The AND's parts with each nested AND's parts spliced in, for every arm to be weighed against the budget alone.
     *
     * @return list<FilterInterface>
     */
    private static function conjuncts(AndFilter $filter): array
    {
        $parts = [];

        foreach ($filter->get() as $child) {
            if (!$child instanceof AndFilter) {
                $parts[] = $child;

                continue;
            }
            array_push(
                $parts,
                ...self::conjuncts($child),
            );
        }

        return $parts;
    }

    private function translateOr(
        OrFilter $filter,
        ?int $namingContextId,
        int $budget,
    ): ?SqlFilterResult {
        // RFC 4526 absolute false evaluates to False rather than Undefined.
        if (Filters::isAbsoluteFalse($filter)) {
            return $this->matchesNothing(true);
        }
        $children = [];
        $values = [];
        $isExact = [];
        $nothing = null;

        foreach ($filter->get() as $child) {
            $result = $this->dispatch(
                $child,
                $namingContextId,
                $budget,
            );

            if ($result === null) {
                return null;
            }

            if ($result->shape->kind === FilterShapeKind::Nothing) {
                $nothing = $nothing?->isExact === false
                    ? $nothing
                    : $result;

                continue;
            }
            $attribute = $result->valuesOf;

            if ($attribute === null) {
                $children[] = $result;

                continue;
            }
            $values[$attribute] ??= [];
            array_push(
                $values[$attribute],
                ...$result->params,
            );
            $isExact[$attribute] = ($isExact[$attribute] ?? true) && $result->isExact;
        }

        $children = SqlFilterComposite::deduplicateParameterless($children);
        $sidecar = $this->sidecar->inContext($namingContextId);

        foreach ($values as $key => $list) {
            $children[] = $sidecar->valueList(
                explode(
                    ',',
                    $key,
                ),
                array_values(array_unique(
                    $list,
                    SORT_STRING,
                )),
                $isExact[$key] ?? false,
            );
        }

        return $this->withinBudget(
            $this->combineOr(
                $children,
                $nothing,
            ),
            $budget,
        );
    }

    /**
     * @param list<SqlFilterResult> $children
     */
    private function combineOr(
        array $children,
        ?SqlFilterResult $nothing,
    ): ?SqlFilterResult {
        $or = match (count($children)) {
            0 => $nothing,
            1 => $children[0],
            default => SqlFilterComposite::combine(
                $children,
                'OR',
            ),
        };

        return $nothing?->isExact === false
            ? $or?->inexact()
            : $or;
    }

    private function translateNot(
        NotFilter $filter,
        ?int $namingContextId,
        int $budget,
    ): ?SqlFilterResult {
        // A negated part is translated whole, as negating a trimmed part would drop matches.
        $result = $this->dispatch(
            $filter->get(),
            $namingContextId,
            PHP_INT_MAX,
        );

        // Negating an inexact superset yields a subset the evaluator cannot widen back.
        if ($result === null || !$result->isExact) {
            return null;
        }

        return $this->withinBudget(
            new SqlFilterResult(
                'NOT (' . $result->sql . ')',
                $result->params,
                shape: FilterShape::not($result->shape),
                correlatedSql: $result->correlatedSql !== null
                    ? 'NOT (' . $result->correlatedSql . ')'
                    : null,
            ),
            $budget,
        );
    }

    /**
     * The result as given, or checked only by its set form when it holds more leaves than the budget.
     */
    private function withinBudget(
        ?SqlFilterResult $result,
        int $budget,
    ): ?SqlFilterResult {
        return $result !== null && $result->shape->leafCount() > $budget
            ? $result->withoutCorrelated()
            : $result;
    }

    private function matchesNothing(bool $isExact): SqlFilterResult
    {
        return new SqlFilterResult(
            '1 = 0',
            [],
            isExact: $isExact,
            shape: FilterShape::nothing(),
            correlatedSql: '1 = 0',
        );
    }
}
