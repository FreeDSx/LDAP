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

use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filter\FilterContainerInterface;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filter\NotFilter;

/**
 * The leaves of a search's filter, each kept translated by a storage that translates filters while the search streams.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SearchFilterLeaves
{
    public static function of(LdapMessageRequest $request): int
    {
        $operation = $request->getRequest();

        // A base read fetches its one entry by name and tests the filter on it, translating nothing.
        if (!$operation instanceof SearchRequest || $operation->getScope() === SearchRequest::SCOPE_BASE_OBJECT) {
            return 0;
        }

        return self::leavesOf($operation->getFilter());
    }

    private static function leavesOf(FilterInterface $filter): int
    {
        if ($filter instanceof NotFilter) {
            return self::leavesOf($filter->get());
        }
        if (!$filter instanceof FilterContainerInterface) {
            return 1;
        }
        $leaves = 0;

        foreach ($filter->get() as $child) {
            $leaves += self::leavesOf($child);
        }

        return $leaves;
    }
}
