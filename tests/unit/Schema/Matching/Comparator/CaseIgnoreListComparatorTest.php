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

use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Matching\Comparator\CaseIgnoreListComparator;
use FreeDSx\Ldap\Schema\Matching\MatchingRuleComparatorRegistry;
use FreeDSx\Ldap\Schema\Matching\SubstringAssertion;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Schema\PreparedParityTrait;

final class CaseIgnoreListComparatorTest extends TestCase
{
    use PreparedParityTrait;

    private CaseIgnoreListComparator $subject;

    protected function setUp(): void
    {
        $this->subject = new CaseIgnoreListComparator();
    }

    public function test_default_registry_shares_the_comparator_for_equality_and_substrings(): void
    {
        $registry = MatchingRuleComparatorRegistry::default();
        $equality = $registry->get(MatchingRuleOid::OID_CASE_IGNORE_LIST_MATCH);
        $substrings = $registry->get(MatchingRuleOid::OID_CASE_IGNORE_LIST_SUBSTRINGS_MATCH);

        self::assertInstanceOf(
            CaseIgnoreListComparator::class,
            $equality,
        );
        self::assertSame(
            $equality,
            $substrings,
        );
    }

    public function test_a_prepared_assertion_answers_as_comparing_each_value_would(): void
    {
        self::assertPreparedAgrees(
            $this->subject,
            '1 Main St $ Springfield',
            '1 Main St$Springfield',
            '1  main  st $  SPRINGFIELD ',
            '1 Main St\24Springfield',
            '1 Main St',
            '2 Main St$Springfield',
        );
        self::assertPreparedSubstringAgrees(
            $this->subject,
            new SubstringAssertion(
                initial: '1 Main',
                any: ['St', 'Spring'],
                final: 'field',
            ),
            '1 Main St$Springfield',
            '1  main  st $  SPRINGFIELD ',
            '1 Main StSpringfield',
            '1 Main$Springfield',
            'Springfield$1 Main St',
        );
    }

    #[DataProvider('equalPairsProvider')]
    public function test_equals_matches_equivalent_lists(
        string $a,
        string $b,
    ): void {
        self::assertTrue($this->subject->equals(
            $a,
            $b,
        ));
        self::assertSame(
            0,
            $this->subject->compare(
                $a,
                $b,
            ),
        );
        self::assertSame(
            $this->subject->indexKey($a),
            $this->subject->indexKey($b),
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function equalPairsProvider(): array
    {
        return [
            'identical' => [
                '1 Main St$Springfield',
                '1 Main St$Springfield',
            ],
            'case folded across lines' => [
                '1 Main St$Springfield',
                '1 main st$springfield',
            ],
            'spaces around separator' => [
                '1 Main St$Springfield',
                '1 Main St $ Springfield',
            ],
            'leading, trailing, and doubled spaces inside lines' => [
                '  1  Main   St  $  Springfield  ',
                '1 Main St$Springfield',
            ],
            'escaped dollar in same line' => [
                '\241,000$PO Box 1',
                ' \241,000 $ po box 1 ',
            ],
            'escaped backslash case variants' => [
                'a\5Cb$c',
                'A\5cb $ C',
            ],
            'escaped backslash before separator' => [
                'a\5C$b',
                'a\5c $ b',
            ],
            'fullwidth dollar normalizes to escaped dollar' => [
                "a\u{FF04}b",
                'a\24b',
            ],
            'unicode case folding and soft hyphen' => [
                "Haupt\u{00AD}straße\$Berlin",
                'hauptstrasse $ berlin',
            ],
        ];
    }

    #[DataProvider('unequalPairsProvider')]
    public function test_equals_rejects_distinct_lists(
        string $a,
        string $b,
    ): void {
        self::assertFalse($this->subject->equals(
            $a,
            $b,
        ));
        self::assertNotSame(
            0,
            $this->subject->compare(
                $a,
                $b,
            ),
        );
        self::assertNotSame(
            $this->subject->indexKey($a),
            $this->subject->indexKey($b),
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function unequalPairsProvider(): array
    {
        return [
            'fewer components' => [
                '1 Main St$Springfield',
                '1 Main St',
            ],
            'extra empty component' => [
                'a$b',
                'a$$b',
            ],
            'escaped dollar does not split like separator' => [
                'a\24b',
                'a$b',
            ],
            'spaces around escaped dollar stay significant' => [
                'a \24 b',
                'a\24b',
            ],
            'escaped backslash followed by 24 differs from escaped dollar' => [
                'a\5C24',
                'a\24',
            ],
            'fullwidth dollar does not split like separator' => [
                "a\u{FF04}b",
                'a$b',
            ],
            'swapped lines' => [
                'a$b',
                'b$a',
            ],
        ];
    }

    #[DataProvider('substringMatchProvider')]
    public function test_substring_matches_within_lines_and_in_order(
        string $value,
        SubstringAssertion $assertion,
    ): void {
        self::assertTrue($this->subject->substringMatches(
            $value,
            $assertion,
        ));
        self::assertTrue($this->subject->prepareSubstring($assertion)->matches($value));
    }

    /**
     * @return array<string, array{string, SubstringAssertion}>
     */
    public static function substringMatchProvider(): array
    {
        return [
            'initial on first line' => [
                '1 Main St$Springfield',
                new SubstringAssertion(initial: '1 main'),
            ],
            'any on first line' => [
                '1 Main St$Springfield',
                new SubstringAssertion(any: ['main']),
            ],
            'any on second line' => [
                '1 Main St$Springfield',
                new SubstringAssertion(any: ['spring']),
            ],
            'final on last line' => [
                '1 Main St$Springfield',
                new SubstringAssertion(final: 'FIELD'),
            ],
            'initial and final on separate lines' => [
                '1 Main St $ Springfield',
                new SubstringAssertion(
                    initial: '1 Main St',
                    final: 'Springfield',
                ),
            ],
            'initial, multiple any across lines, and final' => [
                '1 Main St$Suite 4$Springfield',
                new SubstringAssertion(
                    initial: '1 main',
                    any: ['st', 'suite', 'spring'],
                    final: 'field',
                ),
            ],
            'escaped dollar matches literal dollar in initial' => [
                '\241,000,000 Sweepstakes$PO Box 1',
                new SubstringAssertion(initial: '$1,000'),
            ],
            'escaped dollar matches literal dollar in any' => [
                'Prize \241,000$PO Box 1',
                new SubstringAssertion(any: ['$1,000']),
            ],
            'escaped backslash matches literal backslash' => [
                'a\5Cb$c',
                new SubstringAssertion(any: ['a\\b']),
            ],
            'escaped backslash followed by 24 matches literal backslash 24' => [
                'a\5C24$c',
                new SubstringAssertion(any: ['a\\24']),
            ],
            'any matches past a leading empty line' => [
                '$leading',
                new SubstringAssertion(any: ['lead']),
            ],
        ];
    }

    #[DataProvider('substringNoMatchProvider')]
    public function test_substring_rejects_cross_line_and_out_of_order_matches(
        string $value,
        SubstringAssertion $assertion,
    ): void {
        self::assertFalse($this->subject->substringMatches(
            $value,
            $assertion,
        ));
        self::assertFalse($this->subject->prepareSubstring($assertion)->matches($value));
    }

    /**
     * @return array<string, array{string, SubstringAssertion}>
     */
    public static function substringNoMatchProvider(): array
    {
        return [
            'any spanning line boundary without separator' => [
                '1 Main St$Springfield',
                new SubstringAssertion(any: ['StSpringfield']),
            ],
            'any containing separator literal' => [
                '1 Main St$Springfield',
                new SubstringAssertion(any: ['St$Springfield']),
            ],
            'initial spanning into second line' => [
                '1 Main St$Springfield',
                new SubstringAssertion(initial: '1 Main StS'),
            ],
            'initial naming separator literal' => [
                '1 Main St$Springfield',
                new SubstringAssertion(initial: '1 Main St$'),
            ],
            'final only at end of first line' => [
                '1 Main St$Springfield',
                new SubstringAssertion(final: 'St'),
            ],
            'any fragments out of order across lines' => [
                '1 Main St$Springfield',
                new SubstringAssertion(any: ['Springfield', 'Main']),
            ],
            'overlapping initial and final on one line' => [
                'abc',
                new SubstringAssertion(
                    initial: 'ab',
                    final: 'bc',
                ),
            ],
            'overlapping any and final on last line' => [
                'a$b$c',
                new SubstringAssertion(
                    any: ['a', 'c'],
                    final: 'c',
                ),
            ],
            'escaped dollar does not match raw escape text' => [
                '\241,000$PO Box 1',
                new SubstringAssertion(initial: '\241,000'),
            ],
            'escaped backslash followed by 24 does not match literal dollar' => [
                'a\5C24$c',
                new SubstringAssertion(any: ['a$']),
            ],
            'initial does not skip an empty first line' => [
                '$leading',
                new SubstringAssertion(initial: 'lead'),
            ],
            'final does not skip an empty last line' => [
                'trailing$',
                new SubstringAssertion(final: 'trailing'),
            ],
        ];
    }

    public function test_index_fragment_escapes_dollars_and_backslashes_and_keeps_edge_spaces(): void
    {
        self::assertSame(
            '1 main st\24s',
            $this->subject->indexFragment('1 Main St$S'),
        );
        self::assertSame(
            '\241,000',
            $this->subject->indexFragment('$1,000'),
        );
        self::assertSame(
            ' a\5cb ',
            $this->subject->indexFragment(' A\\B '),
        );
    }
}
