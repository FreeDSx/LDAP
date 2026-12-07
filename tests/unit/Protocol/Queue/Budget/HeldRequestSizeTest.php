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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Queue\Budget;

use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Decoder\Filter\FilterDecoder;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeapAllocation;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class HeldRequestSizeTest extends TestCase
{
    private HeldRequestSize $subject;

    protected function setUp(): void
    {
        $this->subject = new HeldRequestSize();
    }

    public function test_a_request_read_below_its_estimate_is_held_at_its_estimate(): void
    {
        $items = [];
        for ($i = 0; $i < 999; $i++) {
            $items[] = Filters::equal(
                'cn',
                'v' . $i,
            );
        }
        $request = self::search(Filters::or(...$items));
        [$bytes, $elements] = self::sizeOf($request);
        $filterElements = 3 * 999;

        self::assertSame(
            HeldRequests::estimate(
                2 * $bytes,
                $elements + $filterElements,
            ),
            $this->subject->of(
                $request,
                $bytes,
                $elements + $filterElements,
                100_000,
            ),
        );
    }

    public function test_a_request_read_above_its_estimate_is_held_at_the_reading_its_value_copy_and_its_plan(): void
    {
        $request = self::search(Filters::equal(
            'cn',
            self::mixedCase(4_072),
        ));
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            9_000 + HeapAllocation::ofString(4_072 + 7) + self::planOf($elements),
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                9_000,
            ),
        );
    }

    public function test_a_uid_value_at_a_page_edge_is_charged_a_copy_for_each_place_its_name_is_split_off(): void
    {
        $request = self::search(Filters::equal(
            'uniqueMember',
            self::uidValueOf(4_072),
        ));
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            9_000 + 3 * HeapAllocation::ofString(4_072 + 7) + self::planOf($elements),
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                9_000,
            ),
        );
    }

    public function test_a_dn_value_without_a_uid_is_charged_one_copy(): void
    {
        $value = 'cn=' . self::mixedCase(4_064) . ',dc=x';
        $request = self::search(Filters::equal(
            'member',
            $value,
        ));
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            9_000 + HeapAllocation::ofString(4_072 + 7) + self::planOf($elements),
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                9_000,
            ),
        );
    }

    public function test_a_reading_past_the_worst_case_is_held_at_the_worst_case(): void
    {
        $request = self::search(Filters::equal(
            'uniqueMember',
            self::uidValueOf(4_072),
        ));
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            $this->subject->worstCase(
                $bytes,
                $elements,
            ),
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                PHP_INT_MAX,
            ),
        );
    }

    public function test_a_request_asserting_no_uid_is_held_at_most_at_the_worst_case_of_one_copy(): void
    {
        $request = self::search(Filters::equal(
            'cn',
            self::mixedCase(4_072),
        ));
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            (new HeldRequestSize(preparesValues: false))->worstCase(
                $bytes,
                $elements,
            ),
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                PHP_INT_MAX,
            ),
        );
    }

    public function test_a_request_of_the_largest_size_allowed_is_held_within_what_the_largest_may_hold(): void
    {
        $subject = new HeldRequestSize(bytesPerSearchLeaf: HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF);
        $request = self::search(Filters::equal(
            'cn',
            self::mixedCase(4_072),
        ));
        [$bytes, $elements] = self::sizeOf($request);
        $tagAndLengthBytes = 4;

        self::assertLessThanOrEqual(
            $subject->largestHeld(
                $bytes - $tagAndLengthBytes,
                $elements,
            ),
            $subject->of(
                $request,
                $bytes,
                $elements,
                PHP_INT_MAX,
            ),
        );
    }

    public function test_the_largest_request_allowed_holds_its_bytes_and_one_element_for_every_two_bytes(): void
    {
        self::assertSame(
            [129_177, 33_177],
            [
                $this->subject->largestHeld(
                    1_000,
                    0,
                ),
                $this->subject->largestHeld(
                    1_000,
                    100,
                ),
            ],
        );
    }

    public function test_the_largest_request_allowed_counts_each_split_copy_unless_values_are_only_passed_along(): void
    {
        self::assertSame(
            [33_177, 29_101],
            [
                $this->subject->largestHeld(
                    1_000,
                    100,
                ),
                (new HeldRequestSize(preparesValues: false))->largestHeld(
                    1_000,
                    100,
                ),
            ],
        );
    }

    public function test_a_forwarded_value_is_charged_its_copy_but_neither_its_growth_nor_a_plan(): void
    {
        $value = str_repeat(
            "\u{e9}",
            500,
        );
        $request = self::search(Filters::equal(
            'cn',
            $value,
        ));
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            5_000 + HeapAllocation::ofString(strlen($value) + 7),
            (new HeldRequestSize(preparesValues: false))->of(
                $request,
                $bytes,
                $elements,
                5_000,
            ),
        );
    }

    public function test_the_largest_request_allowed_holds_without_bound_when_requests_have_no_size_limit(): void
    {
        self::assertSame(
            PHP_INT_MAX,
            $this->subject->largestHeld(
                0,
                100,
            ),
        );
    }

    public function test_the_largest_request_allowed_holds_a_translated_leaf_per_element_up_to_the_item_limit(): void
    {
        $subject = new HeldRequestSize(bytesPerSearchLeaf: HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF);

        self::assertSame(
            [
                33_177 + 100 * HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF,
                $this->subject->largestHeld(
                    100_000,
                    5_000,
                ) + FilterDecoder::MAX_ITEMS * HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF,
            ],
            [
                $subject->largestHeld(
                    1_000,
                    100,
                ),
                $subject->largestHeld(
                    100_000,
                    5_000,
                ),
            ],
        );
    }

    public function test_each_leaf_of_a_search_filter_is_charged_what_its_translation_keeps(): void
    {
        $subject = new HeldRequestSize(bytesPerSearchLeaf: HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF);
        $request = self::search(Filters::and(
            Filters::equal(
                'cn',
                'a',
            ),
            Filters::not(Filters::present('sn')),
            Filters::or(),
        ));
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                0,
            ) + 2 * HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF,
            $subject->of(
                $request,
                $bytes,
                $elements,
                0,
            ),
        );
    }

    public function test_a_filter_that_is_not_a_search_is_not_charged_a_translation(): void
    {
        $subject = new HeldRequestSize(bytesPerSearchLeaf: HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF);
        $request = new LdapMessageRequest(
            7,
            Operations::delete('cn=foo,dc=foo,dc=bar'),
            Controls::assertion(Filters::equal(
                'cn',
                'foo',
            )),
        );
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                0,
            ),
            $subject->of(
                $request,
                $bytes,
                $elements,
                0,
            ),
        );
    }

    /**
     * @return iterable<string, array{string, int}>
     */
    public static function expansionProvider(): iterable
    {
        yield 'a DN with a multi-valued RDN' => [
            'cn=a+sn=b,dc=x',
            1,
        ];
        yield 'a raw semicolon' => [
            'cn=a;b,dc=x',
            4,
        ];
        yield 'a quote' => [
            'a"b',
            4,
        ];
        yield 'an escape' => [
            'cn=a\2cb,dc=x',
            4,
        ];
        yield 'a byte past ASCII' => [
            "caf\u{e9}",
            11,
        ];
        yield 'raw bytes that are not UTF-8' => [
            "\xFF\xFEab",
            4,
        ];
        yield 'a control byte' => [
            "a\x01b",
            4,
        ];
        yield 'a type named by its OID' => [
            '2.5.4.19=a,dc=x',
            4,
        ];
        yield 'a type named by its OID past the first RDN' => [
            'cn=a,2.5.4.19=b',
            4,
        ];
        yield 'numbers with dots in plain text' => [
            'version 1.2 at 10.0.0.1',
            1,
        ];
        yield 'an RDN value led by a hash' => [
            'o= #a,dc=x',
            4,
        ];
    }

    /**
     * @return iterable<string, array{string, int, int}>
     */
    public static function uidShapeProvider(): iterable
    {
        $name = 'cn=' . self::mixedCase(1_000) . ',dc=x';

        yield 'a uid ending in a capital B' => [
            $name . "#'0101'B",
            3,
            1,
        ];
        yield 'a uid ending in a small b' => [
            $name . "#'0101'b",
            3,
            1,
        ];
        yield 'a space after the bit string' => [
            $name . "#'0101'B ",
            3,
            1,
        ];
        yield 'an escaped hash before the bit string' => [
            $name . "\\#'0101'B",
            3,
            4,
        ];
        yield 'a hash written as a hex pair' => [
            $name . "\\23'0101'B",
            3,
            4,
        ];
        yield 'a name and no uid' => [
            $name,
            1,
            1,
        ];
    }

    #[DataProvider('uidShapeProvider')]
    public function test_a_value_whose_name_any_later_step_may_split_off_is_charged_a_copy_for_each(
        string $value,
        int $copies,
        int $factor,
    ): void {
        $request = self::search(Filters::equal(
            'uniqueMember',
            $value,
        ));
        [$bytes, $elements] = self::sizeOf($request);
        $copy = HeapAllocation::ofString(strlen($value) + 7);
        $growth = $factor === 1
            ? 0
            : $copies * (HeapAllocation::ofString($factor * strlen($value) + 7) - $copy);

        self::assertSame(
            3_000 + $copies * $copy + self::planOf($elements) + $growth,
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                3_000,
            ),
        );
    }

    #[DataProvider('expansionProvider')]
    public function test_a_value_is_charged_what_it_may_grow_to_when_prepared(
        string $value,
        int $factor,
    ): void {
        $request = self::search(Filters::equal(
            'description',
            $value,
        ));
        [$bytes, $elements] = self::sizeOf($request);
        $length = strlen($value);

        self::assertSame(
            HeldRequests::estimate(
                2 * $bytes,
                $elements,
            ) + HeapAllocation::ofString($factor * $length + 7) - HeapAllocation::ofString($length + 7),
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                0,
            ),
        );
    }

    public function test_only_the_value_that_grows_is_charged_its_growth(): void
    {
        $request = self::search(Filters::or(
            Filters::equal(
                'cn',
                self::mixedCase(4_000),
            ),
            Filters::equal(
                'sn',
                "\u{fdfa}",
            ),
        ));
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            HeldRequests::estimate(
                2 * $bytes,
                $elements,
            ) + HeapAllocation::ofString(33 + 7) - HeapAllocation::ofString(3 + 7),
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                0,
            ),
        );
    }

    public function test_a_value_ending_in_a_uid_is_charged_its_growth_for_each_place_its_name_is_split_off(): void
    {
        $value = "cn=caf\u{e9},dc=x#'0101'B";
        $request = self::search(Filters::equal(
            'uniqueMember',
            $value,
        ));
        [$bytes, $elements] = self::sizeOf($request);
        $length = strlen($value);

        self::assertSame(
            HeldRequests::estimate(
                2 * $bytes,
                $elements,
            ) + 3 * (HeapAllocation::ofString(11 * $length + 7) - HeapAllocation::ofString($length + 7)),
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                0,
            ),
        );
    }

    public function test_a_request_asserting_nothing_is_held_at_an_estimate_of_its_bytes_once(): void
    {
        $request = new LdapMessageRequest(
            7,
            Operations::delete('cn=foo,dc=foo,dc=bar'),
        );
        [$bytes, $elements] = self::sizeOf($request);

        self::assertSame(
            HeldRequests::estimate(
                $bytes,
                $elements,
            ),
            $this->subject->of(
                $request,
                $bytes,
                $elements,
                0,
            ),
        );
    }

    private static function planOf(int $elements): int
    {
        return 120 * $elements + 1_024;
    }

    private static function uidValueOf(int $length): string
    {
        return 'cn=' . self::mixedCase($length - 16) . ",dc=x#'0101'B";
    }

    private static function search(FilterInterface $filter): LdapMessageRequest
    {
        return new LdapMessageRequest(
            7,
            Operations::search($filter)->base('dc=x'),
        );
    }

    private static function mixedCase(int $length): string
    {
        return substr(
            str_repeat(
                'AbCdEfGh',
                ($length >> 3) + 1,
            ),
            0,
            $length,
        );
    }

    /**
     * @return array{int, int}
     */
    private static function sizeOf(LdapMessageRequest $request): array
    {
        $encoder = new LdapEncoder();
        $encoded = $encoder->encode($request->toAsn1());
        $encoder->decode($encoded);

        return [strlen($encoded), $encoder->getLastElementCount()];
    }
}
