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

namespace FreeDSx\Ldap\Protocol\Queue\Budget;

use function strlen;

/**
 * The bytes PHP's memory manager takes for a string or an array, rounded to the bin or pages it lands in.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class HeapAllocation
{
    /**
     * A string's header, its length and its trailing null byte, before alignment.
     */
    private const STRING_OVERHEAD = 25;

    /**
     * An array's own header, apart from the block that holds its values.
     */
    private const ARRAY_HEADER = 56;

    /**
     * The fewest slots a packed array holds.
     */
    private const MIN_ARRAY_SLOTS = 8;

    private const LARGEST_SMALL_BLOCK = 3_072;

    private const PAGE = 4_096;

    /**
     * Blocks past this are allocated from the operating system rather than a chunk's pages.
     */
    private const LARGEST_LARGE_BLOCK = 2_093_056;

    /**
     * What a huge block rounds to: the largest page size a kernel uses, or Windows' allocation granularity.
     */
    private const HUGE_ROUNDING = PHP_OS_FAMILY === 'Windows'
        ? 2_097_152
        : 65_536;

    /**
     * The record the memory manager keeps for each huge block.
     */
    private const HUGE_RECORD = 24;

    private const SMALL_BINS = [
        8,
        16,
        24,
        32,
        40,
        48,
        56,
        64,
        80,
        96,
        112,
        128,
        160,
        192,
        224,
        256,
        320,
        384,
        448,
        512,
        640,
        768,
        896,
        1_024,
        1_280,
        1_536,
        1_792,
        2_048,
        2_560,
        3_072,
    ];

    /**
     * The small bin for each block size in units of 8 bytes, built on first use.
     *
     * @var array<int, int>
     */
    private static array $binByEighths = [];

    /**
     * The bytes a string of the length takes.
     */
    public static function ofString(int $length): int
    {
        return self::ofBlock(($length + self::STRING_OVERHEAD + 7) & ~7);
    }

    /**
     * The bytes the strings take, together.
     *
     * @param array<array-key, string> $values
     */
    public static function ofStrings(array $values): int
    {
        $bins = self::$binByEighths !== []
            ? self::$binByEighths
            : self::bins();
        $bytes = 0;

        // One call per array, with the common small sizes looked up inline, keeps estimating cheap for large groups.
        foreach ($values as $value) {
            $block = (strlen($value) + self::STRING_OVERHEAD + 7) & ~7;
            $bytes += $block <= self::LARGEST_SMALL_BLOCK
                ? $bins[$block >> 3]
                : self::ofBlock($block);
        }

        return $bytes;
    }

    /**
     * The bytes a packed array holding this many values takes, its header and its block of slots.
     */
    public static function ofPackedArray(int $count): int
    {
        $slots = self::MIN_ARRAY_SLOTS;
        while ($slots < $count) {
            $slots *= 2;
        }

        return self::ARRAY_HEADER + self::ofBlock(16 * $slots + 8);
    }

    private static function ofBlock(int $size): int
    {
        if ($size <= self::LARGEST_SMALL_BLOCK) {
            $bins = self::$binByEighths !== []
                ? self::$binByEighths
                : self::bins();

            return $bins[($size + 7) >> 3];
        }
        if ($size <= self::LARGEST_LARGE_BLOCK) {
            return self::roundUp(
                $size,
                self::PAGE,
            );
        }

        return self::roundUp(
            $size,
            self::HUGE_ROUNDING,
        ) + self::HUGE_RECORD;
    }

    private static function roundUp(
        int $size,
        int $unit,
    ): int {
        return $size + ($unit - $size % $unit) % $unit;
    }

    /**
     * @return array<int, int>
     */
    private static function bins(): array
    {
        $bins = [];
        $bin = 0;

        for ($eighths = 0; $eighths <= self::LARGEST_SMALL_BLOCK >> 3; $eighths++) {
            while (self::SMALL_BINS[$bin] < $eighths * 8) {
                $bin++;
            }
            $bins[$eighths] = self::SMALL_BINS[$bin];
        }

        return self::$binByEighths = $bins;
    }
}
