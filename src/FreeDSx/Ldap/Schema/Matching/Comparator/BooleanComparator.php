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
use FreeDSx\Ldap\Schema\Matching\Assertion\UnpreparedSubstring;
use FreeDSx\Ldap\Schema\Matching\IndexableComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * Boolean comparator (booleanMatch): compares RFC 4517 boolean literals TRUE/FALSE case-insensitively.
 */
final class BooleanComparator implements MatchingRuleComparatorInterface, IndexableComparatorInterface
{
    public function equals(
        string $a,
        string $b,
    ): bool {
        return strtoupper($a) === strtoupper($b);
    }

    public function compare(
        string $a,
        string $b,
    ): int {
        return strcmp(strtoupper($a), strtoupper($b));
    }

    public function substringMatches(
        string $value,
        SubstringAssertion $assertion,
    ): bool {
        return false;
    }

    public function prepare(string $assertion): PreparedAssertionInterface
    {
        return new KeyedAssertion(
            $this,
            $assertion,
            $this->indexKey($assertion),
        );
    }

    public function prepareSubstring(SubstringAssertion $assertion): PreparedSubstringInterface
    {
        return new UnpreparedSubstring(
            $this,
            $assertion,
        );
    }

    public function indexKey(string $value): string
    {
        return strtoupper($value);
    }

    public function indexFragment(string $fragment): ?string
    {
        return null;
    }
}
