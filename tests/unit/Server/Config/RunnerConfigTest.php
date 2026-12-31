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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class RunnerConfigTest extends TestCase
{
    private RunnerConfig $subject;

    protected function setUp(): void
    {
        $this->subject = new RunnerConfig();
    }

    public function test_it_defaults_to_forking_on_a_single_worker(): void
    {
        self::assertSame(
            RunnerMode::Pcntl,
            $this->subject->getMode(),
        );
        self::assertSame(
            1,
            $this->subject->getWorkers(),
        );
    }

    public function test_it_takes_the_mode_and_workers_from_the_constructor(): void
    {
        $subject = new RunnerConfig(
            RunnerMode::Swoole,
            4,
        );

        self::assertSame(
            RunnerMode::Swoole,
            $subject->getMode(),
        );
        self::assertSame(
            4,
            $subject->getWorkers(),
        );
    }

    public function test_it_builds_a_coroutine_runner_that_auto_detects_its_workers_by_default(): void
    {
        $subject = RunnerConfig::forSwoole();

        self::assertSame(
            RunnerMode::Swoole,
            $subject->getMode(),
        );
        self::assertSame(
            RunnerConfig::AUTO_DETECT_WORKERS,
            $subject->getWorkers(),
        );
    }

    public function test_it_builds_a_coroutine_runner_with_a_fixed_worker_count(): void
    {
        $subject = RunnerConfig::forSwoole(4);

        self::assertSame(
            RunnerMode::Swoole,
            $subject->getMode(),
        );
        self::assertSame(
            4,
            $subject->getWorkers(),
        );
    }

    public function test_it_builds_a_forking_runner(): void
    {
        $subject = RunnerConfig::forPcntl();

        self::assertSame(
            RunnerMode::Pcntl,
            $subject->getMode(),
        );
    }

    public function test_it_builds_a_fiber_runner_that_auto_detects_its_workers_by_default(): void
    {
        $subject = RunnerConfig::forFiber();

        self::assertSame(
            [RunnerMode::Fiber, RunnerConfig::AUTO_DETECT_WORKERS],
            [$subject->getMode(), $subject->getWorkers()],
        );
    }

    public function test_it_builds_a_fiber_runner_with_a_fixed_worker_count(): void
    {
        self::assertSame(
            4,
            RunnerConfig::forFiber(4)->getWorkers(),
        );
    }

    public function test_clients_share_a_process_unless_each_has_its_own(): void
    {
        self::assertSame(
            [false, true, true],
            [
                RunnerConfig::forPcntl()->sharesProcess(),
                RunnerConfig::forSwoole()->sharesProcess(),
                RunnerConfig::forFiber()->sharesProcess(),
            ],
        );
    }

    public function test_it_rejects_a_negative_worker_count_from_the_constructor(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new RunnerConfig(
            RunnerMode::Swoole,
            -1,
        );
    }

    public function test_it_rejects_a_negative_worker_count_from_the_setter(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->subject->setWorkers(-1);
    }

    public function test_it_has_no_memory_limit_by_default(): void
    {
        self::assertNull($this->subject->getMemoryLimit());
    }

    public function test_it_takes_a_memory_limit(): void
    {
        self::assertSame(
            1_073_741_824,
            $this->subject->setMemoryLimit(1_073_741_824)->getMemoryLimit(),
        );
    }

    public function test_it_removes_a_memory_limit(): void
    {
        $this->subject->setMemoryLimit(1_073_741_824);

        self::assertNull($this->subject->setMemoryLimit(null)->getMemoryLimit());
    }

    #[TestWith([0])]
    #[TestWith([-1])]
    public function test_it_rejects_a_memory_limit_below_one_byte(int $bytes): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->subject->setMemoryLimit($bytes);
    }

    public function test_it_defaults_to_a_small_stack_for_each_fiber(): void
    {
        self::assertSame(
            262_144,
            $this->subject->getFiberStackSize(),
        );
    }

    #[TestWith([131_072])]
    #[TestWith([1_048_576])]
    public function test_it_takes_a_stack_size_for_each_fiber(int $bytes): void
    {
        self::assertSame(
            $bytes,
            $this->subject->setFiberStackSize($bytes)->getFiberStackSize(),
        );
    }

    public function test_it_rejects_a_stack_too_small_for_php_to_run_on(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The fiber stack size must be at least 131072 bytes.');

        $this->subject->setFiberStackSize(131_071);
    }

    public function test_it_reads_with_several_query_workers_unless_told_otherwise(): void
    {
        self::assertSame(
            [8, 1],
            [
                $this->subject->getMaxQueryWorkers(),
                $this->subject->setMaxQueryWorkers(1)->getMaxQueryWorkers(),
            ],
        );
    }

    public function test_it_rejects_having_no_query_worker(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->subject->setMaxQueryWorkers(0);
    }
}
