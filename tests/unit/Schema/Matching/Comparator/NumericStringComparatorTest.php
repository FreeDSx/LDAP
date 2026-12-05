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

namespace Tests\Unit\FreeDSx\Ldap\Schema\Matching\Comparator;

use FreeDSx\Ldap\Schema\Matching\Comparator\NumericStringComparator;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\PreparedParityTrait;

final class NumericStringComparatorTest extends TestCase
{
    use PreparedParityTrait;

    private NumericStringComparator $subject;

    protected function setUp(): void
    {
        $this->subject = new NumericStringComparator();
    }

    public function test_a_prepared_assertion_answers_as_comparing_each_value_would(): void
    {
        self::assertPreparedAgrees(
            $this->subject,
            '1 234',
            '1234',
            '12 34',
            '1235',
            '123',
        );
        self::assertPreparedSubstringAgrees(
            $this->subject,
            new SubstringAssertion(
                initial: '1 2',
                final: '4',
            ),
            '1234',
            '1 2 3 4',
            '2134',
        );
    }

    public function test_equals_treats_spaces_as_insignificant(): void
    {
        $result = $this->subject->equals(
            '1 555 555',
            '1555555',
        );

        self::assertTrue($result);
    }

    public function test_equals_folds_compatibility_digits(): void
    {
        self::assertTrue($this->subject->equals(
            "\u{FF11}\u{FF12}\u{FF13}",
            '123',
        ));
    }

    public function test_equals_does_not_match_different_digits(): void
    {
        $result = $this->subject->equals(
            '1555555',
            '1555556',
        );

        self::assertFalse($result);
    }

    public function test_equals_keeps_leading_zeros_significant(): void
    {
        $result = $this->subject->equals(
            '0123',
            '123',
        );

        self::assertFalse($result);
    }

    public function test_compare_orders_by_code_point(): void
    {
        $result = $this->subject->compare(
            '1 2 3',
            '124',
        );

        self::assertLessThan(0, $result);
    }

    public function test_substring_ignores_spaces_on_both_sides(): void
    {
        $result = $this->subject->substringMatches(
            '1 555 867 5309',
            new SubstringAssertion(any: ['8675']),
        );

        self::assertTrue($result);
    }

    public function test_substring_matches_an_initial_across_a_space(): void
    {
        $result = $this->subject->substringMatches(
            '1 555 867',
            new SubstringAssertion(initial: '1555'),
        );

        self::assertTrue($result);
    }

    public function test_index_key_is_shared_by_values_the_rule_calls_equal(): void
    {
        self::assertSame(
            $this->subject->indexKey('1111 2222'),
            $this->subject->indexKey('11112222'),
        );
    }

    public function test_index_key_differs_when_the_digits_differ(): void
    {
        self::assertNotSame(
            $this->subject->indexKey('1111 2222'),
            $this->subject->indexKey('1111 2223'),
        );
    }

    public function test_index_fragment_strips_spaces_the_same_way_a_whole_value_does(): void
    {
        self::assertSame(
            $this->subject->indexKey('1111'),
            $this->subject->indexFragment('11 11'),
        );
    }
}
