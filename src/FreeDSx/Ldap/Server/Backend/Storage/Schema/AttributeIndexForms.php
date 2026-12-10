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
use FreeDSx\Ldap\Schema\Matching\CanonicalIndexKeyInterface;
use FreeDSx\Ldap\Schema\Matching\Comparator\DistinguishedNameComparator;
use FreeDSx\Ldap\Schema\Matching\Comparator\NameAndOptionalUidComparator;
use FreeDSx\Ldap\Schema\Matching\EqualityComparatorResolver;
use FreeDSx\Ldap\Schema\Matching\IndexableComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Schema;

/**
 * The forms a store must key an attribute's values by for its index to answer the rule the evaluator applies.
 *
 * Null means the rule cannot be represented, which leaves the assertion to be evaluated in PHP instead.
 *
 * @internal used by the PDO index writer, the filter translators and the in-memory equality index
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class AttributeIndexForms
{
    public function __construct(
        private Schema $schema,
        private EqualityComparatorResolver $equality,
    ) {}

    /**
     * The stored form of a value, and the form an equality assertion has to be prepared into to meet it.
     */
    public function key(
        string $attribute,
        string $value,
    ): ?string {
        $comparator = $this->equality->for($attribute);

        return $comparator instanceof IndexableComparatorInterface
            ? $comparator->indexKey($value)
            : null;
    }

    /**
     * Whether the attribute's equality rule is a keyed one, which may still decline to key a given value.
     */
    public function hasEqualityKey(string $attribute): bool
    {
        return $this->equality->for($attribute) instanceof IndexableComparatorInterface;
    }

    /**
     * Whether values sharing a stored key are equal under the rule, letting a store settle equality on its own.
     */
    public function hasCanonicalEqualityKey(string $attribute): bool
    {
        return $this->equality->for($attribute) instanceof CanonicalIndexKeyInterface;
    }

    /**
     * Whether the link table's normalized DN comparison answers equality for this attribute.
     */
    public function matchesByLink(
        string $attribute,
        bool $carriesUid,
    ): bool {
        $comparator = $this->equality->for($attribute);

        return $carriesUid
            ? $comparator instanceof NameAndOptionalUidComparator
            : $comparator instanceof DistinguishedNameComparator;
    }

    /**
     * Whether every type in the set resolves to the same equality comparator as the asserted attribute.
     *
     * @param list<string> $types
     */
    public function sharesEqualityKey(
        string $attribute,
        array $types,
    ): bool {
        $expected = $this->equality->for($attribute);

        foreach ($types as $type) {
            if ($this->equality->for($type) !== $expected) {
                return false;
            }
        }

        return true;
    }

    /**
     * One column holds one preparation, so an ordering comparison only reaches it when the same rule owns both.
     *
     * @param ?string $orderingRule The rule the comparison names, else the attribute's own.
     */
    public function orderingKey(
        string $attribute,
        string $value,
        ?string $orderingRule = null,
    ): ?string {
        $ordering = $orderingRule === null
            ? $this->orderingComparator($attribute)
            : $this->schema->getComparator($orderingRule);

        return $ordering !== null && $ordering === $this->equality->for($attribute)
            ? $this->key($attribute, $value)
            : null;
    }

    /**
     * A fragment has to land in the form the equality rule wrote, so a differing SUBSTR rule cannot use the column.
     */
    public function fragment(
        string $attribute,
        string $fragment,
    ): ?string {
        $substring = $this->substringComparator($attribute);

        if ($substring === null || $substring !== $this->equality->for($attribute)) {
            return null;
        }

        return $substring instanceof IndexableComparatorInterface
            ? $substring->indexFragment($fragment)
            : null;
    }

    /**
     * The form a substring index keeps a value in, prepared as the SUBSTR rule prepares the value it matches.
     */
    public function substringKey(
        string $attribute,
        string $value,
    ): ?string {
        $substring = $this->substringComparator($attribute);

        return $substring instanceof IndexableComparatorInterface
            ? $substring->indexKey($value)
            : null;
    }

    /**
     * The form a substring index is asked for a fragment in, prepared as the SUBSTR rule prepares an assertion.
     */
    public function substringFragment(
        string $attribute,
        string $fragment,
    ): ?string {
        $substring = $this->substringComparator($attribute);

        return $substring instanceof IndexableComparatorInterface
            ? $substring->indexFragment($fragment)
            : null;
    }

    /**
     * A type with no rule of its own or from its supertypes has no ordering the stored key could honour.
     */
    private function orderingComparator(string $attribute): ?MatchingRuleComparatorInterface
    {
        $orderingOid = $this->schema->getOrderingRuleOid(Attribute::normalizeName($attribute));

        return $orderingOid === null
            ? null
            : $this->schema->getComparator($orderingOid);
    }

    private function substringComparator(string $attribute): ?MatchingRuleComparatorInterface
    {
        $ruleOid = $this->schema->getSubstringRuleOid(Attribute::normalizeName($attribute));

        return $ruleOid === null
            ? null
            : $this->schema->getComparator($ruleOid);
    }
}
