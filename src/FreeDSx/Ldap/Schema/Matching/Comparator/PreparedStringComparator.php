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
use FreeDSx\Ldap\Schema\Matching\Assertion\PreparedStringSubstring;
use FreeDSx\Ldap\Schema\Matching\CanonicalIndexKeyInterface;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\StringPrep;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * String comparator that applies an RFC 4518 preparation profile, then matches byte-exact.
 */
final readonly class PreparedStringComparator implements MatchingRuleComparatorInterface, CanonicalIndexKeyInterface
{
    private OctetStringComparator $matcher;

    public function __construct(
        private StringPrep $prep,
    ) {
        $this->matcher = new OctetStringComparator();
    }

    public function equals(
        string $a,
        string $b,
    ): bool {
        return $this->prep->prepareForEquality($a)
            === $this->prep->prepareForEquality($b);
    }

    public function compare(
        string $a,
        string $b,
    ): int {
        return strcmp(
            $this->prep->prepareForEquality($a),
            $this->prep->prepareForEquality($b),
        );
    }

    public function substringMatches(
        string $value,
        SubstringAssertion $assertion,
    ): bool {
        return $this->matcher->substringMatches(
            $this->prep->prepareForEquality($value),
            $this->prepareAssertion($assertion),
        );
    }

    public function prepare(string $assertion): PreparedAssertionInterface
    {
        return new KeyedAssertion(
            $this,
            $assertion,
            $this->prep->prepareForEquality($assertion),
        );
    }

    /**
     * A fragment its preparation leaves unchanged stays the filter's own, rather than a copy kept for the plan's life.
     */
    public function prepareSubstring(SubstringAssertion $assertion): PreparedSubstringInterface
    {
        $prepared = $this->prepareAssertion($assertion);

        return new PreparedStringSubstring(
            $this->prep,
            $prepared->initial === $assertion->initial ? $assertion->initial : $prepared->initial,
            $prepared->any === $assertion->any ? $assertion->any : $prepared->any,
            $prepared->final === $assertion->final ? $assertion->final : $prepared->final,
        );
    }

    public function indexKey(string $value): string
    {
        return $this->prep->prepareForEquality($value);
    }

    public function indexFragment(string $fragment): string
    {
        return $this->prep->prepareFragment($fragment);
    }

    private function prepareAssertion(SubstringAssertion $assertion): SubstringAssertion
    {
        return new SubstringAssertion(
            initial: $assertion->initial !== null
                ? $this->prep->prepareFragment($assertion->initial)
                : null,
            any: array_map(
                $this->prep->prepareFragment(...),
                $assertion->any,
            ),
            final: $assertion->final !== null
                ? $this->prep->prepareFragment($assertion->final)
                : null,
        );
    }
}
