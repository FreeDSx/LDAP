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

namespace FreeDSx\Ldap\Schema\Matching;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\OctetStringComparator;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;

/**
 * Resolves the EQUALITY rule an attribute type has, so every path deciding value equality asks the same question.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class EqualityComparatorResolver
{
    use DerivedAttributeTrait;

    private const MAX_REMEMBERED_TYPES = 1024;

    /**
     * Memoized per type, since resolving walks the SUP chain.
     *
     * @var BoundedMemo<string, MatchingRuleComparatorInterface>
     */
    private readonly BoundedMemo $resolved;

    public function __construct(
        private readonly Schema $schema,
        private readonly MatchingRuleComparatorInterface $default = new CaseIgnoreComparator(),
        private readonly MatchingRuleComparatorInterface $undefined = new OctetStringComparator(),
    ) {
        $this->resolved = new BoundedMemo(
            self::MAX_REMEMBERED_TYPES,
            MemoScope::Process,
            $this->resolve(...),
        );
    }

    /**
     * Compares an undefined, non-derived type by its octets, and falls back to the default for a type with no rule.
     */
    public function for(string $attributeName): MatchingRuleComparatorInterface
    {
        return $this->resolved->for(Attribute::normalizeName($attributeName));
    }

    private function resolve(string $type): MatchingRuleComparatorInterface
    {
        // Only identical octets are equal for a stored type outside the schema, as nothing declares how it compares.
        if ($this->schema->getAttributeType($type) === null && !self::describesAnyDerivedAttribute($type)) {
            return $this->undefined;
        }
        $equalityOid = $this->schema->getEqualityRuleOid($type);
        $comparator = $equalityOid !== null
            ? $this->schema->getComparator($equalityOid)
            : null;

        // Implementations disagree on whether a missing rule is undefined, so the permissive reading is taken.
        return $comparator ?? $this->default;
    }
}
