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

namespace FreeDSx\Ldap\Server\Backend\Storage\Schema;

use FreeDSx\Ldap\Search\Filter\FilterAttributeInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\AttributeFilterSupport;

/**
 * The schema derived facts the storage layer needs about an attribute, without handing it the schema itself.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface AttributeContextInterface
{
    /**
     * Whether the attribute orders numerically, or null when it cannot be resolved.
     */
    public function isIntegerOrdered(string $attribute): ?bool;

    /**
     * Whether the attribute uses the LDAP Integer syntax.
     */
    public function hasIntegerSyntax(string $attribute): bool;

    /**
     * Whether the attribute matches without regard to case, or null when it cannot be resolved.
     */
    public function isCaseInsensitive(string $attribute): ?bool;

    /**
     * Whether a sort on this key orders numerically: by the rule it names, or by the attribute's own ordering.
     */
    public function sortsNumerically(
        string $attribute,
        ?string $orderingRule,
    ): bool;

    /**
     * How faithfully SQL alone can answer an assertion on the attribute.
     */
    public function filterSupport(string $attribute): AttributeFilterSupport;

    /**
     * Whether the item names a stored type outside the schema that presence and equality match by its octets.
     */
    public function matchesByOctets(FilterAttributeInterface $filter): bool;

    /**
     * Whether a value conforms to the attribute's syntax (false makes the item Undefined per RFC 4511 4.5.1.7).
     */
    public function assertionValueConforms(
        string $attribute,
        string $value,
    ): bool;

    /**
     * Whether the attribute defines a SUBSTR rule (false makes a substring item Undefined per RFC 4511 4.5.1.7).
     */
    public function hasSubstringRule(string $attribute): bool;

    /**
     * Every spelling of the object identifier a value names, or null when the attribute does not match on OIDs.
     *
     * A store comparing text needs each spelling to narrow on an assertion the schema treats as one value.
     *
     * @return list<string>|null
     */
    public function oidSpellings(
        string $attribute,
        string $value,
    ): ?array;

    /**
     * Lowercased primary names of a supertype and every type descending from it, or empty when none descend.
     *
     * @return list<string>
     */
    public function subtypePrimaryNames(string $attribute): array;
}
