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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Paging;

use FreeDSx\Ldap\Server\Backend\Storage\Paging\SortedWindow;
use PHPUnit\Framework\TestCase;

final class SortedWindowTest extends TestCase
{
    public function test_it_reads_its_keys_from_an_index_to_its_end(): void
    {
        $window = SortedWindow::of(
            0,
            [
                5,
                258,
                256,
                66050,
            ],
            false,
        );

        self::assertSame(
            [
                [256, 66050],
                [],
                4,
                32,
            ],
            [
                $window->keysFrom(2),
                $window->keysFrom(4),
                $window->count(),
                $window->bytes(),
            ],
        );
    }

    public function test_it_reads_no_more_keys_than_asked_for(): void
    {
        $window = self::window([
            1,
            2,
            3,
            4,
        ]);

        self::assertSame(
            [
                [2, 3],
                [4],
            ],
            [
                $window->keysFrom(
                    1,
                    2,
                ),
                $window->keysFrom(
                    3,
                    5,
                ),
            ],
        );
    }

    public function test_it_says_whether_the_list_ends_with_it(): void
    {
        $ending = self::window(
            [1],
            true,
        );

        self::assertSame(
            [true, false],
            [
                $ending->reachesEnd(),
                self::window([1])->reachesEnd(),
            ],
        );
    }

    public function test_windows_of_the_same_keys_from_the_same_position_are_the_same(): void
    {
        $window = self::window([1, 2]);
        $sameKeys = self::window(
            [1, 2],
            true,
        );
        $elsewhere = self::window(
            [1, 2],
            false,
            2,
        );

        self::assertSame(
            [true, false, false],
            [
                $window->isSameAs($sameKeys),
                $window->isSameAs(self::window([2, 1])),
                $window->isSameAs($elsewhere),
            ],
        );
    }

    /**
     * @param list<int> $keys
     */
    private static function window(
        array $keys,
        bool $reachesEnd = false,
        int $offset = 0,
    ): SortedWindow {
        return SortedWindow::of(
            $offset,
            $keys,
            $reachesEnd,
        );
    }
}
