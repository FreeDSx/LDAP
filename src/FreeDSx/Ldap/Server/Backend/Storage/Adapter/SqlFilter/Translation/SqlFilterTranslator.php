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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\AttributeFilterSupport;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeContextInterface;

use function array_push;
use function count;

/**
 * Translates LDAP filter trees to SQL by coordinating leaf translators and boolean combinators.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SqlFilterTranslator implements FilterTranslatorInterface
{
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
            ),
            $filter instanceof OrFilter => $this->translateOr(
                $filter,
                $namingContextId,
            ),
            $filter instanceof NotFilter => $this->translateNot(
                $filter,
                $namingContextId,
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
    ): ?SqlFilterResult {
        $kept = [];
        $nothing = null;
        $isComplete = true;

        foreach ($filter->get() as $child) {
            $result = $this->dispatch(
                $child,
                $namingContextId,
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

        return $this->composite(
            $kept,
            'AND',
            $isComplete,
        );
    }

    private function translateOr(
        OrFilter $filter,
        ?int $namingContextId,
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

        $sidecar = $this->sidecar->inContext($namingContextId);

        foreach ($values as $attribute => $list) {
            $children[] = $sidecar->valueList(
                $attribute,
                $list,
                $isExact[$attribute] ?? false,
            );
        }

        return $this->combineOr(
            $children,
            $nothing,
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
            default => $this->composite(
                $children,
                'OR',
            ),
        };

        return $nothing?->isExact === false
            ? $or?->inexact()
            : $or;
    }

    /**
     * @param list<SqlFilterResult> $children
     */
    private function composite(
        array $children,
        string $operator,
        bool $isComplete = true,
    ): SqlFilterResult {
        $parts = [];
        $correlatedParts = [];
        $shapes = [];
        $params = [];
        $isExact = $isComplete;
        $allCorrelatable = true;

        foreach ($children as $child) {
            $parts[] = '(' . $child->sql . ')';
            $shapes[] = $child->shape;
            array_push(
                $params,
                ...$child->params,
            );
            $isExact = $isExact && $child->isExact;

            if ($child->correlatedSql === null) {
                $allCorrelatable = false;
            } else {
                $correlatedParts[] = '(' . $child->correlatedSql . ')';
            }
        }

        return new SqlFilterResult(
            SqlFilterUtility::grouped(
                $parts,
                $operator,
            ),
            $params,
            isExact: $isExact,
            shape: $operator === 'AND'
                ? FilterShape::all($shapes)
                : FilterShape::any($shapes),
            correlatedSql: $allCorrelatable
                ? SqlFilterUtility::grouped(
                    $correlatedParts,
                    $operator,
                )
                : null,
        );
    }

    private function translateNot(
        NotFilter $filter,
        ?int $namingContextId,
    ): ?SqlFilterResult {
        $result = $this->dispatch(
            $filter->get(),
            $namingContextId,
        );

        // Negating an inexact superset yields a subset the evaluator cannot widen back.
        if ($result === null || !$result->isExact) {
            return null;
        }

        return new SqlFilterResult(
            'NOT (' . $result->sql . ')',
            $result->params,
            shape: FilterShape::not($result->shape),
            correlatedSql: $result->correlatedSql !== null
                ? 'NOT (' . $result->correlatedSql . ')'
                : null,
        );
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
