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

use FreeDSx\Ldap\Protocol\Queue\Budget\HeapAllocation;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\OperatingSystem;

final class HeapAllocationTest extends TestCase
{
    /**
     * @return iterable<string, array{int, int}>
     */
    public static function stringEdgeProvider(): iterable
    {
        yield 'the longest string in the largest bin' => [
            3_047,
            3_072,
        ];
        yield 'one byte past the largest bin' => [
            3_048,
            4_096,
        ];
        yield 'the longest string on one page' => [
            4_071,
            4_096,
        ];
        yield 'one byte past a page' => [
            4_072,
            8_192,
        ];
    }

    #[DataProvider('stringEdgeProvider')]
    public function test_a_string_takes_the_bin_or_the_pages_its_length_lands_in(
        int $length,
        int $bytes,
    ): void {
        self::assertSame(
            $bytes,
            HeapAllocation::ofString($length),
        );
    }

    public function test_a_huge_string_rounds_to_what_the_system_allocates_and_keeps_a_record_of_it(): void
    {
        self::assertSame(
            OperatingSystem::isWindows()
                ? 4_194_328
                : 2_162_712,
            HeapAllocation::ofString(2_097_128),
        );
    }

    public function test_strings_together_take_what_each_takes_alone(): void
    {
        self::assertSame(
            32 + 3_072 + 8_192,
            HeapAllocation::ofStrings([
                'ab',
                str_repeat(
                    'x',
                    3_047,
                ),
                str_repeat(
                    'x',
                    4_072,
                ),
            ]),
        );
    }

    /**
     * @return iterable<string, array{int, int}>
     */
    public static function packedArrayProvider(): iterable
    {
        yield 'an empty array' => [
            0,
            216,
        ];
        yield 'the most values the fewest slots hold' => [
            8,
            216,
        ];
        yield 'one value past them' => [
            9,
            376,
        ];
        yield 'a large group on pages' => [
            1_025,
            36_920,
        ];
    }

    #[DataProvider('packedArrayProvider')]
    public function test_a_packed_array_takes_its_header_and_slots_doubled_to_fit_its_values(
        int $count,
        int $bytes,
    ): void {
        self::assertSame(
            $bytes,
            HeapAllocation::ofPackedArray($count),
        );
    }
}
