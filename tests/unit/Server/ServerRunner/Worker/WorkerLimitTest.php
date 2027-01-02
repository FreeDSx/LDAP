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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Worker;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\ServerRunner\ProcessTraits;
use FreeDSx\Ldap\Server\ServerRunner\Worker\SingleWorkerReason;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class WorkerLimitTest extends TestCase
{
    private ServerOptions $options;

    private SystemResources&MockObject $resources;

    private PhpRuntime&MockObject $php;

    private bool $canFork = true;

    private bool $canSignal = true;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::defaults()->setRunnerConfig(RunnerConfig::forFiber(4));
        $this->resources = $this->createMock(SystemResources::class);
        $this->php = $this->createMock(PhpRuntime::class);
        $this->php
            ->method('supportsForking')
            ->willReturnCallback(fn(): bool => $this->canFork);
        $this->php
            ->method('supportsSignals')
            ->willReturnCallback(fn(): bool => $this->canSignal);
    }

    public function test_the_forking_runner_accepts_on_one_process_without_a_limit(): void
    {
        $this->options->setRunnerConfig(RunnerConfig::forPcntl());

        self::assertSame(
            [1, null],
            $this->workersAndReason(true),
        );
    }

    public function test_several_workers_are_kept_when_the_backend_and_the_listener_can_be_shared(): void
    {
        self::assertSame(
            [4, null],
            $this->workersAndReason(true),
        );
    }

    public function test_a_backend_that_cannot_be_shared_limits_the_workers_to_one(): void
    {
        self::assertSame(
            [1, SingleWorkerReason::StorageNotShareable],
            $this->workersAndReason(false),
        );
    }

    #[DataProvider('fiberWorkersProvider')]
    public function test_fiber_workers_share_one_listener_where_php_can_fork_and_signal_them(
        bool $canFork,
        bool $canSignal,
        int $workers,
        ?SingleWorkerReason $reason,
    ): void {
        $this->options->getNetworkConfig()->setTransport('unix');
        $this->canFork = $canFork;
        $this->canSignal = $canSignal;

        self::assertSame(
            [$workers, $reason],
            $this->workersAndReason(true),
        );
    }

    /**
     * @return array<string, array{bool, bool, int, ?SingleWorkerReason}>
     */
    public static function fiberWorkersProvider(): array
    {
        return [
            'with both' => [
                true,
                true,
                4,
                null,
            ],
            'without fork' => [
                false,
                true,
                1,
                SingleWorkerReason::ProcessesUnavailable,
            ],
            'without signals' => [
                true,
                false,
                1,
                SingleWorkerReason::ProcessesUnavailable,
            ],
        ];
    }

    /**
     * @param list<string> $missingFunctions
     * @param list<string> $autoloadFiles
     * @param list<string> $ownObjects
     */
    #[DataProvider('startedWorkersProvider')]
    public function test_workers_that_start_anew_need_what_they_are_started_with(
        array $missingFunctions,
        array $autoloadFiles,
        array $ownObjects,
        int $workers,
        ?SingleWorkerReason $reason,
    ): void {
        $this->php
            ->method('isWindows')
            ->willReturn(true);
        $this->php
            ->method('missingProcessFunctions')
            ->willReturn($missingFunctions);
        $this->php
            ->method('autoloadFiles')
            ->willReturn($autoloadFiles);

        self::assertSame(
            [$workers, $reason],
            $this->workersAndReason(
                true,
                $ownObjects,
            ),
        );
    }

    /**
     * @return array<string, array{list<string>, list<string>, list<string>, int, ?SingleWorkerReason}>
     */
    public static function startedWorkersProvider(): array
    {
        return [
            'nothing missing' => [
                [],
                ['autoload.php'],
                [],
                4,
                null,
            ],
            'a missing function' => [
                ['proc_terminate'],
                ['autoload.php'],
                [],
                1,
                SingleWorkerReason::ProcessesUnavailable,
            ],
            'no autoloader' => [
                [],
                [],
                [],
                1,
                SingleWorkerReason::ProcessesUnavailable,
            ],
            'own objects' => [
                [],
                ['autoload.php'],
                ['logger'],
                1,
                SingleWorkerReason::ObjectsNotShareable,
            ],
        ];
    }

    #[DataProvider('autoDetectedWorkersProvider')]
    public function test_auto_detection_takes_a_worker_per_cpu_up_to_sixteen(
        int $cpus,
        int $workers,
    ): void {
        $this->options->setRunnerConfig(RunnerConfig::forFiber());
        $this->resources
            ->method('cpuCount')
            ->willReturn($cpus);

        self::assertSame(
            [$workers, null],
            $this->workersAndReason(true),
        );
    }

    /**
     * @return array<string, array{int, int}>
     */
    public static function autoDetectedWorkersProvider(): array
    {
        return [
            'one CPU' => [1, 1],
            'fewer CPUs than the cap' => [8, 8],
            'as many CPUs as the cap' => [16, 16],
            'more CPUs than the cap' => [64, 16],
        ];
    }

    public function test_a_configured_count_may_exceed_what_auto_detection_takes(): void
    {
        $this->options->setRunnerConfig(RunnerConfig::forFiber(32));

        self::assertSame(
            [32, null],
            $this->workersAndReason(true),
        );
    }

    #[DataProvider('workersFittingMemoryProvider')]
    public function test_auto_detection_takes_only_the_workers_that_get_the_recommended_memory_each(
        int $memoryLimit,
        int $workers,
    ): void {
        $this->options->setRunnerConfig(RunnerConfig::forFiber()->setMemoryLimit($memoryLimit));
        $this->resources
            ->method('cpuCount')
            ->willReturn(8);

        self::assertSame(
            [$workers, null],
            $this->workersAndReason(true),
        );
    }

    /**
     * @return array<string, array{int, int}>
     */
    public static function workersFittingMemoryProvider(): array
    {
        return [
            'less than one process needs' => [
                67_108_864,
                1,
            ],
            'enough for one worker and the task process' => [
                268_435_456,
                1,
            ],
            'one byte short of two workers and the task process' => [
                402_653_183,
                1,
            ],
            'enough for two workers and the task process' => [
                402_653_184,
                2,
            ],
            'more than every CPU needs' => [
                4_294_967_296,
                8,
            ],
        ];
    }

    #[DataProvider('workersFittingLargeRequestsProvider')]
    public function test_auto_detection_takes_only_the_workers_that_can_each_admit_the_largest_request(
        int $memoryLimit,
        ?int $maxHeldRequestSize,
        int $workers,
    ): void {
        $this->options->setRunnerConfig(RunnerConfig::forFiber()->setMemoryLimit($memoryLimit));
        $network = $this->options->getNetworkConfig()->setMaxRequestSize(52_428_800);
        if ($maxHeldRequestSize !== null) {
            $network->setMaxHeldRequestSize($maxHeldRequestSize);
        }
        $this->resources
            ->method('cpuCount')
            ->willReturn(8);

        self::assertSame(
            [$workers, null],
            $this->workersAndReason(true),
        );
    }

    /**
     * @return array<string, array{int, ?int, int}>
     */
    public static function workersFittingLargeRequestsProvider(): array
    {
        return [
            'one byte short of two workers and the task process' => [
                924_846_911,
                null,
                1,
            ],
            'enough for two workers and the task process' => [
                924_846_912,
                null,
                2,
            ],
            'enough for four workers when the held size is configured' => [
                938_477_920,
                200_000_000,
                4,
            ],
        ];
    }

    public function test_a_configured_count_is_kept_when_its_workers_get_less_than_the_recommended_memory(): void
    {
        $this->options->setRunnerConfig(RunnerConfig::forFiber(4)->setMemoryLimit(268_435_456));

        self::assertSame(
            [4, null],
            $this->workersAndReason(true),
        );
    }

    public function test_auto_detection_leaves_the_memory_kept_for_query_workers(): void
    {
        $this->options->setRunnerConfig(RunnerConfig::forFiber()->setMemoryLimit(1_073_741_824));
        $this->resources
            ->method('cpuCount')
            ->willReturn(8);

        self::assertSame(
            [7, 5],
            [
                $this->limit(true)->workers(),
                $this->limit(
                    true,
                    new WorkerLimits(
                        8,
                        4,
                    ),
                )->workers(),
            ],
        );
    }

    /**
     * @param list<string> $ownObjects
     * @return array{int, ?SingleWorkerReason}
     */
    private function workersAndReason(
        bool $backendSupportsMultipleWorkers,
        array $ownObjects = [],
    ): array {
        $limit = $this->limit(
            $backendSupportsMultipleWorkers,
            ownObjects: $ownObjects,
        );

        return [
            $limit->workers(),
            $limit->singleWorkerReason(),
        ];
    }

    /**
     * @param list<string> $ownObjects
     */
    private function limit(
        bool $backendSupportsMultipleWorkers,
        WorkerLimits $queryWorkers = new WorkerLimits(),
        array $ownObjects = [],
    ): WorkerLimit {
        return new WorkerLimit(
            $this->options,
            $this->resources,
            $this->php,
            new ProcessTraits(
                $backendSupportsMultipleWorkers,
                descriptorsPerClient: 1,
                ownObjects: $ownObjects,
            ),
            $queryWorkers,
        );
    }
}
