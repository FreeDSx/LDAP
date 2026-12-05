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
use FreeDSx\Ldap\Schema\Matching\StringPrep;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * Numeric string comparator treating spaces as insignificant (RFC 4517 section 4.2.22).
 */
final class NumericStringComparator implements
    MatchingRuleComparatorInterface,
    CanonicalIndexKeyInterface,
    NormalizingComparatorInterface
{
    use NormalizedIndexFormsTrait;

    private readonly CaseExactComparator $exact;

    public function __construct(
        private readonly StringPrep $prep = new StringPrep(),
    ) {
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
            $this->normalizeAssertion($assertion),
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
            $this->exact->prepareSubstring($this->normalizeAssertion($assertion)),
        );
    }

    /**
     * RFC 4518 2.6.2: every space is insignificant, so the profile's space handling is simply undone here.
     */
    public function normalize(string $value): string
    {
        return str_replace(
            ' ',
            '',
            $this->prep->prepareForEquality($value),
        );
    }

    private function normalizeAssertion(SubstringAssertion $assertion): SubstringAssertion
    {
        return new SubstringAssertion(
            initial: $assertion->initial !== null ? $this->normalize($assertion->initial) : null,
            any: array_map(
                $this->normalize(...),
                $assertion->any,
            ),
            final: $assertion->final !== null ? $this->normalize($assertion->final) : null,
        );
    }
}
