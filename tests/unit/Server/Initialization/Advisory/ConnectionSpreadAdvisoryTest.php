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

use FreeDSx\Ldap\Server\Initialization\Advisory\ConnectionSpreadAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ConnectionSpreadAdvisoryTest extends TestCase
{
    private WorkerLimit&MockObject $limit;

    protected function setUp(): void
    {
        $this->limit = $this->createMock(WorkerLimit::class);
        $this->limit
            ->method('requested')
            ->willReturn(4);
    }

    public function test_it_warns_with_the_requested_workers_when_the_platform_does_not_spread_connections(): void
    {
        $this->limit
            ->method('bindsEachWorker')
            ->willReturn(true);

        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::ConnectionsNotSpread,
                    ['requested_workers' => 4],
                ),
            ],
            (new ConnectionSpreadAdvisory(
                $this->limit,
                false,
            ))->warnings(),
        );
    }

    public function test_it_does_not_warn_when_the_platform_spreads_connections(): void
    {
        $this->limit
            ->method('bindsEachWorker')
            ->willReturn(true);

        self::assertSame(
            [],
            (new ConnectionSpreadAdvisory(
                $this->limit,
                true,
            ))->warnings(),
        );
    }

    public function test_it_does_not_warn_for_a_single_worker_or_several_that_share_a_listener(): void
    {
        $this->limit
            ->method('bindsEachWorker')
            ->willReturn(false);

        self::assertSame(
            [],
            (new ConnectionSpreadAdvisory(
                $this->limit,
                false,
            ))->warnings(),
        );
    }
}
