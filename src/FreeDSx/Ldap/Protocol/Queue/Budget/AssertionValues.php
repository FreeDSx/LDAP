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

namespace FreeDSx\Ldap\Protocol\Queue\Budget;

use FreeDSx\Ldap\Control\AssertionControl;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\CompareRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filter\AttributeValueAssertionInterface;
use FreeDSx\Ldap\Search\Filter\FilterContainerInterface;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Search\Filter\NotFilter;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;
use Generator;

use function iterator_to_array;

/**
 * The values a request asserts, as the server prepares and keeps them while it runs.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class AssertionValues
{
    /**
     * @return list<string>
     */
    public static function of(LdapMessageRequest $request): array
    {
        return iterator_to_array(
            self::describedOf($request),
            false,
        );
    }

    /**
     * Each value keyed by the attribute whose rules prepare it, or by null when no attribute decides that.
     *
     * @return Generator<string|null, string>
     */
    public static function describedOf(LdapMessageRequest $request): Generator
    {
        $operation = $request->getRequest();

        // An unbind or abandon never evaluates its controls.
        if ($operation instanceof UnbindRequest || $operation instanceof AbandonRequest) {
            return;
        }
        if ($operation instanceof SearchRequest || $operation instanceof CompareRequest) {
            yield from self::collect($operation->getFilter());
        }
        $controls = $request->controls();
        $assertion = $controls->get(Control::OID_ASSERTION);
        $vlv = $controls->get(Control::OID_VLV);

        if ($assertion instanceof AssertionControl) {
            yield from self::collect($assertion->getFilter());
        }
        // A typedown's target is prepared under its sort key's ordering rule.
        if ($vlv instanceof VlvControl && $vlv->getAssertion() !== null) {
            yield self::typedownAttributeOf($request) => $vlv->getAssertion();
        }
    }

    /**
     * @return Generator<string|null, string>
     */
    private static function collect(FilterInterface $filter): Generator
    {
        if ($filter instanceof FilterContainerInterface) {
            foreach ($filter->get() as $child) {
                yield from self::collect($child);
            }

            return;
        }
        if ($filter instanceof NotFilter) {
            yield from self::collect($filter->get());

            return;
        }
        if ($filter instanceof AttributeValueAssertionInterface) {
            yield $filter->getAttribute() => $filter->getValue();

            return;
        }
        if ($filter instanceof MatchingRuleFilter) {
            // A rule the filter names may prepare the value by another syntax than its attribute's.
            $preparedAs = $filter->getMatchingRule() === null
                ? $filter->getAttribute()
                : null;
            yield $preparedAs => $filter->getValue();

            return;
        }
        if (!$filter instanceof SubstringFilter) {
            return;
        }

        foreach ([$filter->getStartsWith(), ...$filter->getContains(), $filter->getEndsWith()] as $fragment) {
            if ($fragment !== null) {
                yield $filter->getAttribute() => $fragment;
            }
        }
    }

    /**
     * The primary sort key's attribute, or null when the key names an ordering rule of its own.
     */
    private static function typedownAttributeOf(LdapMessageRequest $request): ?string
    {
        $sorting = $request->controls()->get(Control::OID_SORTING);
        $primary = $sorting instanceof SortingControl
            ? ($sorting->getSortKeys()[0] ?? null)
            : null;

        return $primary?->getOrderingRule() === null
            ? $primary?->getAttribute()
            : null;
    }
}
