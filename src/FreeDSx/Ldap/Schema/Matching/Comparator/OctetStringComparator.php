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

use FreeDSx\Ldap\Schema\Matching\Assertion\UnpreparedAssertion;
use FreeDSx\Ldap\Schema\Matching\Assertion\UnpreparedSubstring;
use FreeDSx\Ldap\Schema\Matching\FragmentMatchingTrait;
use FreeDSx\Ldap\Schema\Matching\IndexableComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * Exact byte-for-byte comparator (octetStringMatch): no case folding or normalization.
 */
final class OctetStringComparator implements MatchingRuleComparatorInterface, IndexableComparatorInterface
{
    use FragmentMatchingTrait;

    public function equals(
        string $a,
        string $b,
    ): bool {
        return $a === $b;
    }

    public function indexKey(string $value): string
    {
        return $value;
    }

    public function indexFragment(string $fragment): string
    {
        return $fragment;
    }

    public function compare(
        string $a,
        string $b,
    ): int {
        return strcmp($a, $b);
    }

    public function prepare(string $assertion): PreparedAssertionInterface
    {
        return new UnpreparedAssertion(
            $this,
            $assertion,
        );
    }

    public function prepareSubstring(SubstringAssertion $assertion): PreparedSubstringInterface
    {
        return new UnpreparedSubstring(
            $this,
            $assertion,
        );
    }

    public function substringMatches(
        string $value,
        SubstringAssertion $assertion,
    ): bool {
        return self::fragmentsMatch(
            $value,
            $assertion->initial,
            $assertion->any,
            $assertion->final,
        );
    }
}
