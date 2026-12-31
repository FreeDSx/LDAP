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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class WorkerLimitsTest extends TestCase
{
    /**
     * @return array<string, array{RunnerConfig, StorageConfigInterface}>
     */
    public static function noWorkersProvider(): array
    {
        return [
            'SQLite in memory on the fiber runner' => [RunnerConfig::forFiber(), PdoConfig::forSqlite(':memory:')],
            'memory on the fiber runner' => [RunnerConfig::forFiber(), new InMemoryStorageConfig()],
            'SQLite on the forking runner' => [RunnerConfig::forPcntl(), self::sqlite()],
            'SQLite on the Swoole runner' => [RunnerConfig::forSwoole(), self::sqlite()],
            'MySQL on the forking runner' => [RunnerConfig::forPcntl(), self::mysql()],
            'MySQL on the Swoole runner' => [RunnerConfig::forSwoole(), self::mysql()],
        ];
    }

    #[DataProvider('noWorkersProvider')]
    public function test_a_server_without_a_need_for_workers_keeps_all_of_its_memory(
        RunnerConfig $runner,
        StorageConfigInterface $storage,
    ): void {
        $subject = WorkerLimits::of(
            $runner,
            $storage,
        );

        self::assertFalse($subject->areNeeded());
        self::assertFalse($subject->takeEveryRead());
        self::assertSame(
            [0, null, 1_073_741_824],
            [
                $subject->total(),
                $subject->memoryOfEach(1_073_741_824),
                $subject->memoryLeft(1_073_741_824),
            ],
        );
    }

    public function test_mysql_on_the_fiber_runner_reads_with_as_many_as_configured_and_writes_with_four(): void
    {
        $subject = WorkerLimits::of(
            RunnerConfig::forFiber()->setMaxQueryWorkers(12),
            self::mysql(),
        );

        self::assertSame(
            [12, 4, 16, true],
            [
                $subject->readers(),
                $subject->writers(),
                $subject->total(),
                $subject->takeEveryRead(),
            ],
        );
    }

    public function test_sqlite_on_the_fiber_runner_writes_with_one_and_leaves_it_the_short_reads(): void
    {
        $subject = WorkerLimits::of(
            RunnerConfig::forFiber()->setMaxQueryWorkers(12),
            self::sqlite(),
        );

        self::assertSame(
            [12, 1, 13, false],
            [
                $subject->readers(),
                $subject->writers(),
                $subject->total(),
                $subject->takeEveryRead(),
            ],
        );
    }

    /**
     * @return array<string, array{array{int, int}, int, array{int, int}}>
     */
    public static function dividedProvider(): array
    {
        return [
            'one process' => [[8, 4], 1, [8, 4]],
            'two processes' => [[8, 4], 2, [4, 2]],
            'too many processes for the configured number' => [[8, 4], 16, [2, 1]],
            'fewer reads configured than each process gets at least' => [[1, 1], 4, [1, 1]],
            'none needed' => [[0, 0], 4, [0, 0]],
        ];
    }

    /**
     * @param array{int, int} $configured
     * @param array{int, int} $expected
     */
    #[DataProvider('dividedProvider')]
    public function test_several_server_processes_divide_the_workers_with_enough_for_each(
        array $configured,
        int $processes,
        array $expected,
    ): void {
        $ofProcess = (new WorkerLimits(...$configured))->dividedAmong($processes);

        self::assertSame(
            $expected,
            [$ofProcess->readers(), $ofProcess->writers()],
        );
    }

    public function test_the_workers_of_several_server_processes_share_the_same_quarter_of_the_memory(): void
    {
        $subject = (new WorkerLimits(
            8,
            4,
        ))->dividedAmong(4);

        self::assertSame(
            [214_748_364, 9_663_676_416],
            [
                $subject->memoryOfEach(12_884_901_888),
                $subject->memoryLeft(12_884_901_888),
            ],
        );
    }

    public function test_the_workers_of_one_server_process_share_a_quarter_of_the_memory(): void
    {
        $subject = (new WorkerLimits(
            2,
            2,
        ))->dividedAmong(1);

        self::assertSame(
            [134_217_728, 1_610_612_736],
            [
                $subject->memoryOfEach(2_147_483_648),
                $subject->memoryLeft(2_147_483_648),
            ],
        );
    }

    public function test_a_worker_gets_enough_memory_for_a_large_entry_even_on_a_small_server(): void
    {
        $subject = new WorkerLimits(
            8,
            4,
        );

        self::assertSame(
            [67_108_864, 201_326_592],
            [
                $subject->memoryOfEach(268_435_456),
                $subject->memoryLeft(268_435_456),
            ],
        );
    }

    public function test_the_workers_are_not_limited_when_the_server_is_not(): void
    {
        $subject = new WorkerLimits(
            8,
            4,
        );

        self::assertNull($subject->memoryOfEach(null));
        self::assertNull($subject->memoryLeft(null));
    }

    private static function sqlite(): PdoConfig
    {
        return PdoConfig::forSqlite('/var/lib/ldap.sqlite');
    }

    private static function mysql(): PdoConfig
    {
        return PdoConfig::forMysql(
            'mysql:host=localhost;dbname=ldap',
            'ldap',
            'secret',
        );
    }
}
