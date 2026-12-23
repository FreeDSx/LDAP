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
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\Advisory\ServerMemoryLimitAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use PHPUnit\Framework\TestCase;

final class ServerMemoryLimitAdvisoryTest extends TestCase
{
    private const SERVER_MEMORY = 1_073_741_824;

    private NetworkConfig $network;

    protected function setUp(): void
    {
        $this->network = (new NetworkConfig())->setMaxHeldRequestSize(16_777_216);
    }

    public function test_it_warns_with_the_limits_in_effect_when_fewer_connections_fit_than_are_configured(): void
    {
        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::ServerMemoryLimit,
                    [
                        'server_memory_limit' => self::SERVER_MEMORY,
                        'max_connections' => 36,
                        'max_held_request_size' => 16_777_216,
                    ],
                ),
            ],
            $this->advisoryFor(self::SERVER_MEMORY)->warnings(),
        );
    }

    public function test_it_does_not_warn_when_every_configured_connection_fits(): void
    {
        $this->network->setMaxConnections(36);

        self::assertSame(
            [],
            $this->advisoryFor(self::SERVER_MEMORY)->warnings(),
        );
    }

    public function test_it_does_not_warn_when_no_memory_is_set_for_the_server(): void
    {
        self::assertSame(
            [],
            $this->advisoryFor(null)->warnings(),
        );
    }

    private function advisoryFor(?int $serverMemory): ServerMemoryLimitAdvisory
    {
        $resources = new SystemResources(
            memoryLimit: new MemoryLimit(134_217_728),
            isCodeShared: false,
        );
        $memory = new ServerMemory(
            resources: $resources,
            bytes: $serverMemory,
            isProcessPerConnection: true,
        );

        return new ServerMemoryLimitAdvisory(
            $this->network,
            $memory,
            new ConnectionCapacity(
                $memory,
                new RequestBudget(resources: $resources),
            ),
        );
    }
}
