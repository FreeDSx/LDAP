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
 * Telephone number comparator (telephoneNumberMatch): strips spaces and hyphens before comparing case-insensitively.
 */
final class TelephoneNumberComparator implements
    MatchingRuleComparatorInterface,
    CanonicalIndexKeyInterface,
    NormalizingComparatorInterface
{
    use NormalizedIndexFormsTrait;

    /**
     * The hyphens and the space RFC 4518 2.6.3 calls insignificant.
     */
    private const INSIGNIFICANT = [
        ' ',
        "\u{002D}",
        "\u{058A}",
        "\u{2010}",
        "\u{2011}",
        "\u{2212}",
        "\u{FE63}",
        "\u{FF0D}",
    ];

    private readonly CaseIgnoreComparator $caseIgnore;

    public function __construct(
        private readonly StringPrep $prep = new StringPrep(),
    ) {
        $this->caseIgnore = new CaseIgnoreComparator();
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
        return $this->caseIgnore->substringMatches(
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
            $this->caseIgnore->prepareSubstring($this->normalizeAssertion($assertion)),
        );
    }

    /**
     * The preparation profile only rearranges spaces, which are removed here along with the hyphens.
     */
    public function normalize(string $value): string
    {
        return str_replace(
            self::INSIGNIFICANT,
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
