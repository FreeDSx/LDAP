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
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\SearchLimits;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function sprintf;

final class SearchLimitSettingsTest extends TestCase
{
    public function test_it_caps_searches_by_default(): void
    {
        $subject = new SearchLimitSettings();

        self::assertSame(
            [1000, 120, 1000, 5000, 0, 0, 25, null],
            [
                $subject->getMaxSearchSize(),
                $subject->getMaxSearchTimeLimit(),
                $subject->getMaxSearchPageSize(),
                $subject->getMaxSearchLookthrough(),
                $subject->getMaxSearchPagedLookthrough(),
                $subject->getMaxSearchVlvLookthrough(),
                $subject->getMaxPagingSessions(),
                $subject->getMaxLinkedValues(),
            ],
        );
    }

    #[DataProvider('capProvider')]
    public function test_a_negative_cap_is_refused(string $cap): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(sprintf(
            'The search limit "%s" cannot be negative.',
            $cap,
        ));

        // @phpstan-ignore argument.type
        new SearchLimitSettings(...[$cap => -1]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function capProvider(): iterable
    {
        yield 'size' => ['maxSearchSize'];
        yield 'time limit' => ['maxSearchTimeLimit'];
        yield 'page size' => ['maxSearchPageSize'];
        yield 'lookthrough' => ['maxSearchLookthrough'];
        yield 'paged lookthrough' => ['maxSearchPagedLookthrough'];
        yield 'VLV lookthrough' => ['maxSearchVlvLookthrough'];
        yield 'paging sessions' => ['maxPagingSessions'];
        yield 'linked values' => ['maxLinkedValues'];
    }

    public function test_the_search_limits_carry_its_caps(): void
    {
        $subject = new SearchLimitSettings(
            maxSearchSize: 500,
            maxSearchTimeLimit: 60,
            maxSearchPageSize: 250,
            maxSearchLookthrough: 4000,
            maxSearchPagedLookthrough: 100000,
            maxSearchVlvLookthrough: 20000,
            maxPagingSessions: 5,
            maxLinkedValues: 3000,
        );

        self::assertEquals(
            new SearchLimits(
                maxSearchSize: 500,
                maxSearchTimeLimit: 60,
                maxSearchPageSize: 250,
                maxSearchLookthrough: 4000,
                maxSearchPagedLookthrough: 100000,
                maxPagingSessions: 5,
                maxLinkedValues: 3000,
                maxSearchVlvLookthrough: 20000,
            ),
            $subject->toSearchLimits(),
        );
    }
}
