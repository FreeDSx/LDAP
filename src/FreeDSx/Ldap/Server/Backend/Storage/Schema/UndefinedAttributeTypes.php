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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Search\Filter\ApproximateFilter;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\FilterAttributeInterface;
use FreeDSx\Ldap\Search\Filter\MatchingRuleFilter;
use FreeDSx\Ldap\Search\Filter\PresentFilter;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;

/**
 * Which filter items on a type outside the schema match by the value's octets, as Lenient and Off store such types.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UndefinedAttributeTypes
{
    use DerivedAttributeTrait;

    public function __construct(
        private Schema $schema,
        private SchemaValidationMode $validationMode,
    ) {}

    /**
     * Whether the item names a stored type the schema does not define and asks only for a present or equal value.
     */
    public function matchesByOctets(FilterAttributeInterface $filter): bool
    {
        $description = $filter->getAttribute();

        return $description !== null
            && $this->validationMode !== SchemaValidationMode::Strict
            && self::asksForPresenceOrEquality($filter)
            && $this->isUndefined($description);
    }

    private function isUndefined(string $description): bool
    {
        return Attribute::isValidDescription($description)
            && !self::describesAnyDerivedAttribute($description)
            && $this->schema->getAttributeType(Attribute::normalizeName($description)) === null;
    }

    /**
     * Octets give no order and no substring rule, and a named rule cannot be known to apply.
     */
    private static function asksForPresenceOrEquality(FilterAttributeInterface $filter): bool
    {
        return $filter instanceof PresentFilter
            || $filter instanceof EqualityFilter
            || $filter instanceof ApproximateFilter
            || ($filter instanceof MatchingRuleFilter && $filter->getMatchingRule() === null);
    }
}
