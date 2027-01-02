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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Initialization\Advisory\ObjectsNotSharedAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\ServerRunner\Worker\SingleWorkerReason;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ObjectsNotSharedAdvisoryTest extends TestCase
{
    public function test_it_names_the_settings_that_keep_the_server_to_one_process(): void
    {
        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::ObjectsNotShared,
                    ['settings' => ['logger (OwnLogger)']],
                ),
            ],
            $this->advisory(
                SingleWorkerReason::ObjectsNotShareable,
                4,
            )->warnings(),
        );
    }

    #[DataProvider('silentProvider')]
    public function test_it_does_not_warn_when_the_objects_make_no_difference(
        ?SingleWorkerReason $reason,
        int $wanted,
    ): void {
        self::assertSame(
            [],
            $this->advisory(
                $reason,
                $wanted,
            )->warnings(),
        );
    }

    /**
     * @return array<string, array{?SingleWorkerReason, int}>
     */
    public static function silentProvider(): array
    {
        return [
            'one process is enough' => [SingleWorkerReason::ObjectsNotShareable, 1],
            'another reason' => [SingleWorkerReason::StorageNotShareable, 4],
            'several workers' => [null, 4],
        ];
    }

    private function advisory(
        ?SingleWorkerReason $reason,
        int $wanted,
    ): ObjectsNotSharedAdvisory {
        $limit = $this->createStub(WorkerLimit::class);
        $limit
            ->method('singleWorkerReason')
            ->willReturn($reason);
        $limit
            ->method('wanted')
            ->willReturn($wanted);
        $limit
            ->method('ownObjects')
            ->willReturn(['logger (OwnLogger)']);

        return new ObjectsNotSharedAdvisory($limit);
    }
}
