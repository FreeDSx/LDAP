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

    /**
     * Whether the value holds the fragments byte-exact, in order and without overlapping.
     *
     * @internal
     * @param list<string> $any
     */
    public static function fragmentsMatch(
        string $value,
        ?string $initial,
        array $any,
        ?string $final,
    ): bool {
        if ($initial !== null && !str_starts_with($value, $initial)) {
            return false;
        }

        $pos = $initial !== null ? strlen($initial) : 0;

        foreach ($any as $substr) {
            $found = strpos($value, $substr, $pos);
            if ($found === false) {
                return false;
            }
            $pos = $found + strlen($substr);
        }

        if ($final === null) {
            return true;
        }

        $finalStart = strlen($value) - strlen($final);

        return $finalStart >= $pos
            && str_ends_with(
                $value,
                $final,
            );
    }
}
