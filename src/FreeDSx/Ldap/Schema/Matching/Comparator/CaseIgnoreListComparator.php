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

use FreeDSx\Ldap\Schema\Matching\Assertion\CaseIgnoreListSubstring;
use FreeDSx\Ldap\Schema\Matching\Assertion\KeyedAssertion;
use FreeDSx\Ldap\Schema\Matching\CanonicalIndexKeyInterface;
use FreeDSx\Ldap\Schema\Matching\CaseIgnoreListTrait;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Schema\Matching\PreparedSubstringInterface;
use FreeDSx\Ldap\Schema\Matching\StringPrep;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

use function array_map;
use function implode;
use function strcmp;
use function strtr;

/**
 * Sequence-aware case-insensitive list comparator (caseIgnoreListMatch / caseIgnoreListSubstringsMatch).
 */
final readonly class CaseIgnoreListComparator implements MatchingRuleComparatorInterface, CanonicalIndexKeyInterface
{
    use CaseIgnoreListTrait;

    /**
     * Re-escaping keeps literal dollars and backslashes apart from the line separator in index keys.
     */
    private const ESCAPE = [
        '\\' => '\\5c',
        '$' => '\\24',
    ];

    public function __construct(
        private StringPrep $prep = new StringPrep(foldCase: true),
    ) {}

    public function equals(
        string $a,
        string $b,
    ): bool {
        return $this->indexKey($a) === $this->indexKey($b);
    }

    public function compare(
        string $a,
        string $b,
    ): int {
        return strcmp(
            $this->indexKey($a),
            $this->indexKey($b),
        );
    }

    public function substringMatches(
        string $value,
        SubstringAssertion $assertion,
    ): bool {
        return self::linesMatch(
            $this->preparedLines(
                $this->prep,
                $value,
            ),
            $assertion->initial !== null
                ? $this->prep->prepareFragment($assertion->initial)
                : null,
            array_map(
                $this->prep->prepareFragment(...),
                $assertion->any,
            ),
            $assertion->final !== null
                ? $this->prep->prepareFragment($assertion->final)
                : null,
        );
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
        return new CaseIgnoreListSubstring(
            $this->prep,
            $assertion->initial !== null
                ? $this->prep->prepareFragment($assertion->initial)
                : null,
            array_map(
                $this->prep->prepareFragment(...),
                $assertion->any,
            ),
            $assertion->final !== null
                ? $this->prep->prepareFragment($assertion->final)
                : null,
        );
    }

    public function indexKey(string $value): string
    {
        return implode(
            '$',
            array_map(
                static fn(string $line): string => strtr(
                    $line,
                    self::ESCAPE,
                ),
                $this->preparedLines(
                    $this->prep,
                    $value,
                ),
            ),
        );
    }

    public function indexFragment(string $fragment): string
    {
        return strtr(
            $this->prep->prepareFragment($fragment),
            self::ESCAPE,
        );
    }
}
