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

namespace Tests\Support\FreeDSx\Ldap\Schema;

use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorInterface;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;

/**
 * Asserts that a rule's prepared forms answer every value as comparing it with the assertion directly would.
 */
trait PreparedParityTrait
{
    private static function assertPreparedAgrees(
        MatchingRuleComparatorInterface $rule,
        string $assertion,
        string ...$values,
    ): void {
        $prepared = $rule->prepare($assertion);

        foreach ($values as $value) {
            self::assertSame(
                $rule->compare(
                    $value,
                    $assertion,
                ) <=> 0,
                $prepared->compare($value) <=> 0,
                "compare: {$value}",
            );
            self::assertSame(
                $rule->equals(
                    $value,
                    $assertion,
                ),
                $prepared->matches($value),
                "matches: {$value}",
            );
        }
    }

    private static function assertPreparedSubstringAgrees(
        MatchingRuleComparatorInterface $rule,
        SubstringAssertion $assertion,
        string ...$values,
    ): void {
        $prepared = $rule->prepareSubstring($assertion);

        foreach ($values as $value) {
            self::assertSame(
                $rule->substringMatches(
                    $value,
                    $assertion,
                ),
                $prepared->matches($value),
                $value,
            );
        }
    }
}
