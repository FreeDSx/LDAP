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

namespace FreeDSx\Ldap\Schema\Matching\Comparator;

use FreeDSx\Ldap\Schema\Matching\Assertion\KeyedNameAndOptionalUidAssertion;
use FreeDSx\Ldap\Schema\Matching\Assertion\NameAndOptionalUidAssertion;
use FreeDSx\Ldap\Schema\Matching\Assertion\UnpreparedSubstring;
use FreeDSx\Ldap\Schema\Matching\IndexableComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\NameAndOptionalUid;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * RFC 4517 §4.2.34: the names have to match, and the identifier must be absent from both or equal in both.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NameAndOptionalUidComparator implements MatchingRuleComparatorInterface, IndexableComparatorInterface
{
    public function __construct(
        private MatchingRuleComparatorInterface $name = new DistinguishedNameComparator(),
        private MatchingRuleComparatorInterface $uid = new BitStringComparator(),
    ) {}

    public function equals(
        string $a,
        string $b,
    ): bool {
        $left = NameAndOptionalUid::parse($a);
        $right = NameAndOptionalUid::parse($b);

        if (!$this->name->equals($left->name, $right->name)) {
            return false;
        }

        // One side carrying an identifier the other lacks is a mismatch, which is what makes the rule commutative.
        if ($left->uid === null || $right->uid === null) {
            return $left->uid === $right->uid;
        }

        return $this->uid->equals($left->uid, $right->uid);
    }

    /**
     * Orders by the stored keys, so every storage sorts the values alike.
     */
    public function compare(
        string $a,
        string $b,
    ): int {
        $left = $this->indexKey($a);
        $right = $this->indexKey($b);

        if ($left === null || $right === null) {
            return $this->compareParts(
                $a,
                $b,
            );
        }

        return strcmp(
            $left,
            $right,
        );
    }

    public function substringMatches(
        string $value,
        SubstringAssertion $assertion,
    ): bool {
        return false;
    }

    public function prepare(string $assertion): PreparedAssertionInterface
    {
        $parsed = NameAndOptionalUid::parse($assertion);
        $name = $this->name;
        $uid = $this->uid;

        if ($name instanceof DistinguishedNameComparator && $uid instanceof BitStringComparator) {
            return $this->keyed(
                $name,
                $uid,
                $parsed,
            );
        }

        return new NameAndOptionalUidAssertion(
            $this,
            $this->indexKey($assertion),
            $this->name->prepare($parsed->name),
            $parsed->uid === null
                ? null
                : $this->uid->prepare($parsed->uid),
        );
    }

    public function prepareSubstring(SubstringAssertion $assertion): PreparedSubstringInterface
    {
        return new UnpreparedSubstring(
            $this,
            $assertion,
        );
    }

    /**
     * The identifier is appended after a '#' only when it is present.
     */
    public function indexKey(string $value): ?string
    {
        if (!$this->name instanceof IndexableComparatorInterface || !$this->uid instanceof IndexableComparatorInterface) {
            return null;
        }

        $parsed = NameAndOptionalUid::parse($value);
        $nameKey = $this->name->indexKey($parsed->name);

        if ($nameKey === null) {
            return null;
        }

        if ($parsed->uid === null) {
            return $nameKey;
        }

        $uidKey = $this->uid->indexKey($parsed->uid);

        return $uidKey === null
            ? null
            : $nameKey . '#' . $uidKey;
    }

    public function indexFragment(string $fragment): ?string
    {
        return null;
    }

    private function keyed(
        DistinguishedNameComparator $name,
        BitStringComparator $uid,
        NameAndOptionalUid $parsed,
    ): KeyedNameAndOptionalUidAssertion {
        $nameKey = $name->indexKey($parsed->name);
        $uidKey = $parsed->uid === null
            ? null
            : $uid->indexKey($parsed->uid);

        return new KeyedNameAndOptionalUidAssertion(
            $name,
            $uid,
            $nameKey,
            $uidKey,
            $uidKey === null
                ? $nameKey
                : $nameKey . '#' . $uidKey,
        );
    }

    /**
     * Orders by the name and then the identifier, for a part comparator that gives no key.
     */
    private function compareParts(
        string $a,
        string $b,
    ): int {
        $left = NameAndOptionalUid::parse($a);
        $right = NameAndOptionalUid::parse($b);
        $byName = $this->name->compare(
            $left->name,
            $right->name,
        );

        if ($byName !== 0) {
            return $byName;
        }

        // An absent identifier sorts before any present one.
        if ($left->uid === null || $right->uid === null) {
            return ($left->uid !== null) <=> ($right->uid !== null);
        }

        return $this->uid->compare(
            $left->uid,
            $right->uid,
        );
    }
}
