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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeap;
use PDO;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SqliteHeapTest extends TestCase
{
    public function test_it_reads_the_page_cache_in_kibibytes_or_pages_as_the_connection_sets_it(): void
    {
        $pdo = new PDO('sqlite::memory:');
        $pdo->exec('PRAGMA page_size = 8192');
        $pdo->exec('PRAGMA cache_size = -500');
        $inKibibytes = SqliteHeap::of($pdo);
        $pdo->exec('PRAGMA cache_size = 100');
        $inPages = SqliteHeap::of($pdo);

        self::assertSame(
            [512_000, 819_200],
            [$inKibibytes->pageCacheSize, $inPages->pageCacheSize],
        );
    }

    public function test_a_build_without_a_heap_limit_cannot_enforce_one(): void
    {
        $this->expectException(RuntimeException::class);

        (new SqliteHeap(
            null,
            true,
            2_048_000,
        ))->assertEnforceable();
    }

    public function test_a_build_that_does_not_count_its_memory_cannot_enforce_a_limit(): void
    {
        $this->expectException(RuntimeException::class);

        (new SqliteHeap(
            1_048_576,
            false,
            2_048_000,
        ))->assertEnforceable();
    }

    public function test_one_connection_needs_its_page_cache_plus_working_memory(): void
    {
        self::assertSame(
            3_358_720,
            (new SqliteHeap(
                0,
                true,
                2_048_000,
            ))->connectionMinimum(),
        );
    }

    #[DataProvider('limitProvider')]
    public function test_only_a_limit_smaller_than_what_one_connection_needs_is_below_it(
        ?int $limit,
        bool $isBelow,
    ): void {
        self::assertSame(
            $isBelow,
            (new SqliteHeap(
                $limit,
                true,
                2_048_000,
            ))->isBelowConnectionMinimum(),
        );
    }

    /**
     * @return iterable<string, array{int|null, bool}>
     */
    public static function limitProvider(): iterable
    {
        yield 'a limit smaller than the cache' => [
            1_048_576,
            true,
        ];
        yield 'a limit the size of the cache' => [
            2_048_000,
            true,
        ];
        yield 'a limit just short of what a connection needs' => [
            3_358_719,
            true,
        ];
        yield 'a limit of what a connection needs' => [
            3_358_720,
            false,
        ];
        yield 'no limit' => [
            0,
            false,
        ];
        yield 'a build without one' => [
            null,
            false,
        ];
    }
}
