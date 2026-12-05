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

use FreeDSx\Ldap\Schema\Matching\Assertion\KeyedAssertion;
use FreeDSx\Ldap\Schema\Matching\Assertion\NormalizedSubstring;
use FreeDSx\Ldap\Schema\Matching\CanonicalIndexKeyInterface;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\NormalizingComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * Bit string comparator matching the bits within the 'nnnn'B form (RFC 4517 section 4.2.1).
 */
final class BitStringComparator implements
    MatchingRuleComparatorInterface,
    CanonicalIndexKeyInterface,
    NormalizingComparatorInterface
{
    private readonly CaseExactComparator $exact;

    public function __construct()
    {
        $this->exact = new CaseExactComparator();
    }

    public function equals(
        string $a,
        string $b,
    ): bool {
        return $this->normalize($a) === $this->normalize($b);
    }

    public function compare(
        string $a,
        string $b,
    ): int {
        return strcmp(
            $this->normalize($a),
            $this->normalize($b),
        );
    }

    public function substringMatches(
        string $value,
        SubstringAssertion $assertion,
    ): bool {
        return $this->exact->substringMatches(
            $this->normalize($value),
            $assertion,
        );
    }

    public function prepare(string $assertion): PreparedAssertionInterface
    {
        return new KeyedAssertion(
            $this,
            $assertion,
            $this->normalize($assertion),
        );
    }

    public function prepareSubstring(SubstringAssertion $assertion): PreparedSubstringInterface
    {
        return new NormalizedSubstring(
            $this,
            $this->exact->prepareSubstring($assertion),
        );
    }

    public function indexKey(string $value): string
    {
        return $this->normalize($value);
    }

    /**
     * A fragment is matched against the bits untransformed, the way substringMatches leaves the assertion alone.
     */
    public function indexFragment(string $fragment): string
    {
        return $fragment;
    }

    /**
     * A value that is not in the 'nnnn'B form is compared as-is rather than silently reduced to nothing.
     */
    public function normalize(string $value): string
    {
        $trimmed = trim($value);

        // A closing lowercase b is accepted because RFC 4512's ABNF reads quoted literals without regard to case.
        if (preg_match("/^'([01]*)'[Bb]$/", $trimmed, $matches) !== 1) {
            return $trimmed;
        }

        return $matches[1];
    }
}
