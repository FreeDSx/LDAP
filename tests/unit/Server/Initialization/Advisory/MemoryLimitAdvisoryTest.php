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

use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Initialization\Advisory\MemoryLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class MemoryLimitAdvisoryTest extends TestCase
{
    private const HELD_REQUEST_SIZE = 536_870_912;

    private ServerOptions $options;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::defaults()->setRunnerConfig(RunnerConfig::forFiber(1));
    }

    public function test_it_warns_when_the_clients_can_need_more_than_the_memory_limit(): void
    {
        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::MemoryLimit,
                    [
                        'memory_limit' => 134_217_728,
                        'max_connections' => 1_024,
                        'max_held_request_size' => self::HELD_REQUEST_SIZE,
                    ],
                ),
            ],
            $this->advisoryFor(new MemoryLimit(134_217_728))->warnings(),
        );
    }

    public function test_it_does_not_warn_when_there_is_memory_for_every_connection_and_what_it_holds(): void
    {
        self::assertSame(
            [],
            $this->advisoryFor(new MemoryLimit(1_073_741_824))->warnings(),
        );
    }

    public function test_it_does_not_warn_for_the_forking_runner(): void
    {
        $this->options->setRunnerConfig(RunnerConfig::forPcntl());

        self::assertSame(
            [],
            $this->advisoryFor(new MemoryLimit(134_217_728))->warnings(),
        );
    }

    public function test_it_warns_when_what_the_process_held_once_ready_leaves_too_little(): void
    {
        self::assertCount(
            1,
            $this->advisoryFor(
                new MemoryLimit(1_073_741_824),
                600_000_000,
            )->warnings(),
        );
    }

    public function test_it_counts_only_the_clients_the_process_can_serve(): void
    {
        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::MemoryLimit,
                    [
                        'memory_limit' => 134_217_728,
                        'max_connections' => 960,
                        'max_held_request_size' => self::HELD_REQUEST_SIZE,
                    ],
                ),
            ],
            $this->advisoryFor(
                new MemoryLimit(134_217_728),
                ceiling: new ConnectionCeiling(1_024),
            )->warnings(),
        );
    }

    public function test_it_does_not_warn_when_there_is_memory_for_the_share_of_each_process(): void
    {
        $memoryLimit = new MemoryLimit(560_000_000);

        self::assertSame(
            [1, 0],
            [
                count($this->advisoryFor($memoryLimit)->warnings()),
                count($this->advisoryFor(
                    $memoryLimit,
                    ceiling: new ConnectionCeiling(processes: 4),
                )->warnings()),
            ],
        );
    }

    private function advisoryFor(
        MemoryLimit $memoryLimit,
        int $baseline = 0,
        ConnectionCeiling $ceiling = new ConnectionCeiling(),
    ): MemoryLimitAdvisory {
        $this->options->getNetworkConfig()->setMaxHeldRequestSize(self::HELD_REQUEST_SIZE);
        $resources = new SystemResources(memoryLimit: $memoryLimit);
        $resources->recordBaseline($baseline);

        return new MemoryLimitAdvisory(
            $this->options,
            $resources,
            new RequestBudget(),
            $ceiling,
        );
    }
}
