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

use FreeDSx\Ldap\Schema\Matching\Assertion\IntegerAssertion;
use FreeDSx\Ldap\Schema\Matching\Assertion\UnpreparedSubstring;
use FreeDSx\Ldap\Schema\Matching\CanonicalIntegerTrait;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * Integer comparator (integerMatch / integerOrderingMatch): compares string representations as integers.
 */
final class IntegerComparator implements MatchingRuleComparatorInterface
{
    use CanonicalIntegerTrait;

    public function equals(
        string $a,
        string $b,
    ): bool {
        $left = self::canonical($a);
        $right = self::canonical($b);

        return $left !== null
            && $left === $right;
    }

    public function compare(
        string $a,
        string $b,
    ): int {
        $left = self::canonical($a);
        $right = self::canonical($b);

        if ($left === null || $right === null) {
            return strcmp($a, $b);
        }

        return self::compareCanonical($left, $right);
    }

    public function substringMatches(
        string $value,
        SubstringAssertion $assertion,
    ): bool {
        return false;
    }

    public function prepare(string $assertion): PreparedAssertionInterface
    {
        return new IntegerAssertion(
            $assertion,
            self::canonical($assertion),
        );
    }

    public function prepareSubstring(SubstringAssertion $assertion): PreparedSubstringInterface
    {
        return new UnpreparedSubstring(
            $this,
            $assertion,
        );
    }
}
