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
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Operation\Request\CompareRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filter\AttributeValueAssertionInterface;
use FreeDSx\Ldap\Search\Filter\FilterContainerInterface;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Search\Filter\NotFilter;
use FreeDSx\Ldap\Search\Filter\SubstringFilter;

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
        $values = [];
        $operation = $request->getRequest();

        if ($operation instanceof SearchRequest || $operation instanceof CompareRequest) {
            self::collect(
                $operation->getFilter(),
                $values,
            );
        }
        $controls = $request->controls();
        $assertion = $controls->get(Control::OID_ASSERTION);
        $vlv = $controls->get(Control::OID_VLV);

        if ($assertion instanceof AssertionControl) {
            self::collect(
                $assertion->getFilter(),
                $values,
            );
        }
        // A typedown's target is prepared under its sort key's ordering rule.
        if ($vlv instanceof VlvControl && $vlv->getAssertion() !== null) {
            $values[] = $vlv->getAssertion();
        }

        return $values;
    }

    /**
     * @param list<string> $values
     */
    private static function collect(
        FilterInterface $filter,
        array &$values,
    ): void {
        if ($filter instanceof FilterContainerInterface) {
            foreach ($filter->get() as $child) {
                self::collect(
                    $child,
                    $values,
                );
            }

            return;
        }
        if ($filter instanceof NotFilter) {
            self::collect(
                $filter->get(),
                $values,
            );

            return;
        }
        if ($filter instanceof AttributeValueAssertionInterface || $filter instanceof MatchingRuleFilter) {
            $values[] = $filter->getValue();

            return;
        }
        if (!$filter instanceof SubstringFilter) {
            return;
        }

        foreach ([$filter->getStartsWith(), ...$filter->getContains(), $filter->getEndsWith()] as $fragment) {
            if ($fragment !== null) {
                $values[] = $fragment;
            }
        }
    }
}
