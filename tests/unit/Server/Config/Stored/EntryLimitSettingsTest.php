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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class EntryLimitSettingsTest extends TestCase
{
    public function test_every_limit_is_set_by_default(): void
    {
        self::assertSame(
            [
                10_000,
                32_768,
                8_388_608,
            ],
            self::limitsOf(new EntryLimitSettings()),
        );
    }

    /**
     * @param array{int<0, max>, int<0, max>, int<0, max>} $limits
     */
    #[DataProvider('acceptedLimitProvider')]
    public function test_a_limit_may_be_zero_or_as_low_as_the_lowest(array $limits): void
    {
        self::assertSame(
            $limits,
            self::limitsOf(new EntryLimitSettings(...$limits)),
        );
    }

    /**
     * @return iterable<string, array{array{int<0, max>, int<0, max>, int<0, max>}}>
     */
    public static function acceptedLimitProvider(): iterable
    {
        yield 'lifted' => [
            [
                0,
                0,
                0,
            ],
        ];
        yield 'the lowest' => [
            [
                16,
                1024,
                65_536,
            ],
        ];
    }

    /**
     * @param array<string, int<0, max>> $limit
     */
    #[DataProvider('refusedLimitProvider')]
    public function test_a_limit_below_the_lowest_is_refused(
        array $limit,
        string $message,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new EntryLimitSettings(...$limit);
    }

    /**
     * @return iterable<string, array{array<string, int>, string}>
     */
    public static function refusedLimitProvider(): iterable
    {
        yield 'the values of an attribute' => [
            ['maxAttributeValues' => 15],
            'The entry limit "maxAttributeValues" must be zero, or 16 or more.',
        ];
        yield 'the bytes of a value' => [
            ['maxValueBytes' => 1023],
            'The entry limit "maxValueBytes" must be zero, or 1024 or more.',
        ];
        yield 'the bytes of an entry' => [
            ['maxEntryBytes' => 65_535],
            'The entry limit "maxEntryBytes" must be zero, or 65536 or more.',
        ];
        yield 'a negative limit' => [
            ['maxEntryBytes' => -1],
            'The entry limit "maxEntryBytes" must be zero, or 65536 or more.',
        ];
    }

    /**
     * @return array{int, int, int}
     */
    private static function limitsOf(EntryLimitSettings $settings): array
    {
        return [
            $settings->getMaxAttributeValues(),
            $settings->getMaxValueBytes(),
            $settings->getMaxEntryBytes(),
        ];
    }
}
