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

use FreeDSx\Ldap\Schema\Matching\Assertion\NormalizedAssertion;
use FreeDSx\Ldap\Schema\Matching\Assertion\NormalizedSubstring;
use FreeDSx\Ldap\Schema\Matching\IndexableComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\NormalizingComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * Compares only the leading component of a parenthesised definition (RFC 4517 sections 4.2.15 and 4.2.26).
 */
final readonly class FirstComponentComparator implements
    MatchingRuleComparatorInterface,
    IndexableComparatorInterface,
    NormalizingComparatorInterface
{
    public function __construct(private MatchingRuleComparatorInterface $component) {}

    public function equals(
        string $a,
        string $b,
    ): bool {
        return $this->component->equals(
            $this->normalize($a),
            $this->normalize($b),
        );
    }

    public function compare(
        string $a,
        string $b,
    ): int {
        return $this->component->compare(
            $this->normalize($a),
            $this->normalize($b),
        );
    }

    public function substringMatches(
        string $value,
        SubstringAssertion $assertion,
    ): bool {
        return $this->component->substringMatches(
            $this->normalize($value),
            $assertion,
        );
    }

    public function prepare(string $assertion): PreparedAssertionInterface
    {
        return new NormalizedAssertion(
            $this,
            $this->component->prepare($this->normalize($assertion)),
        );
    }

    public function prepareSubstring(SubstringAssertion $assertion): PreparedSubstringInterface
    {
        return new NormalizedSubstring(
            $this,
            $this->component->prepareSubstring($assertion),
        );
    }

    public function indexKey(string $value): ?string
    {
        return $this->component instanceof IndexableComparatorInterface
            ? $this->component->indexKey($this->normalize($value))
            : null;
    }

    public function indexFragment(string $fragment): ?string
    {
        return $this->component instanceof IndexableComparatorInterface
            ? $this->component->indexFragment($fragment)
            : null;
    }

    /**
     * A value without parentheses is returned whole, so a bare assertion still compares against a full definition.
     */
    public function normalize(string $value): string
    {
        $trimmed = trim($value);

        if (!str_starts_with($trimmed, '(')) {
            return $trimmed;
        }

        $component = strtok(
            ltrim(substr($trimmed, 1)),
            " \t\r\n)",
        );

        return $component === false
            ? ''
            : $component;
    }
}
