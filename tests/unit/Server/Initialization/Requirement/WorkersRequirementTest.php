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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Initialization\Requirement\WorkersRequirement;
use FreeDSx\Ldap\Server\ServerRunner\Worker\SingleWorkerReason;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class WorkersRequirementTest extends TestCase
{
    #[DataProvider('reasonsProvider')]
    public function test_several_workers_that_cannot_run_are_refused_with_the_reason(
        SingleWorkerReason $reason,
        string $message,
    ): void {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage("The server cannot run 4 workers: {$message}");

        $this->requirement(
            4,
            $reason,
        )->assertMet();
    }

    /**
     * @return array<string, array{SingleWorkerReason, string}>
     */
    public static function reasonsProvider(): array
    {
        return [
            'storage' => [
                SingleWorkerReason::StorageNotShareable,
                'in-memory storage',
            ],
            'no processes' => [
                SingleWorkerReason::ProcessesUnavailable,
                'PHP needs the functions of the pcntl',
            ],
            'own objects' => [
                SingleWorkerReason::ObjectsNotShareable,
                'on Windows, a setup file must set the objects of these settings: logger (OwnLogger)',
            ],
        ];
    }

    #[DataProvider('metProvider')]
    public function test_it_is_met(
        int $workers,
        ?SingleWorkerReason $reason,
    ): void {
        $this->expectNotToPerformAssertions();

        $this->requirement(
            $workers,
            $reason,
        )->assertMet();
    }

    /**
     * @return array<string, array{int, ?SingleWorkerReason}>
     */
    public static function metProvider(): array
    {
        return [
            'several workers that can run' => [4, null],
            'one worker where no more can run' => [1, SingleWorkerReason::StorageNotShareable],
            'auto-detected workers where one can run' => [
                RunnerConfig::AUTO_DETECT_WORKERS,
                SingleWorkerReason::StorageNotShareable,
            ],
        ];
    }

    private function requirement(
        int $workers,
        ?SingleWorkerReason $reason,
    ): WorkersRequirement {
        $limit = $this->createStub(WorkerLimit::class);
        $limit
            ->method('singleWorkerReason')
            ->willReturn($reason);
        $limit
            ->method('ownObjects')
            ->willReturn(['logger (OwnLogger)']);

        return new WorkersRequirement(
            RunnerConfig::forFiber($workers),
            $limit,
        );
    }
}
