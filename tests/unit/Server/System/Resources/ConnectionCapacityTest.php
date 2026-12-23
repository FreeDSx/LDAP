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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Resources;

use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ConnectionCapacityTest extends TestCase
{
    private const GIBIBYTE = 1_073_741_824;

    private const CONNECTION_OVERHEAD = 12_582_912;

    private const BASELINE = 20_971_520;

    /**
     * Half of what a 128 MiB limit leaves past the baseline.
     */
    private const OWN_HELD_SIZE = 56_623_104;

    private NetworkConfig $network;

    protected function setUp(): void
    {
        $this->network = new NetworkConfig();
    }

    public function test_the_configured_limits_stand_when_no_memory_is_set_for_the_server(): void
    {
        self::assertSame(
            [1_024, false, self::OWN_HELD_SIZE, false],
            $this->limitsWithin(null),
        );
    }

    public function test_the_server_memory_lowers_the_connections_to_those_that_fit(): void
    {
        [$maxConnections, $isLimited] = $this->limitsWithin(2 * self::GIBIBYTE);

        self::assertSame(
            [114, true],
            [$maxConnections, $isLimited],
        );
    }

    public function test_more_connections_fit_when_their_processes_share_the_code_they_load(): void
    {
        self::assertSame(
            172,
            $this->capacityWithin(
                2 * self::GIBIBYTE,
                isCodeShared: true,
            )->maxConnections($this->network),
        );
    }

    public function test_a_lower_configured_limit_stands_and_gives_each_connection_more_room(): void
    {
        $this->network->setMaxConnections(40);

        self::assertSame(
            [
                40,
                false,
                40_579_891,
                true,
            ],
            $this->limitsWithin(2 * self::GIBIBYTE),
        );
    }

    public function test_the_connections_that_fit_become_the_limit_when_there_is_none(): void
    {
        $this->network->setMaxConnections(0);

        self::assertSame(
            114,
            $this->capacityWithin(2 * self::GIBIBYTE)->maxConnections($this->network),
        );
    }

    public function test_a_connection_never_holds_more_than_its_own_memory_limit_allows(): void
    {
        $this->network->setMaxConnections(2);

        self::assertSame(
            [2, false, self::OWN_HELD_SIZE, false],
            $this->limitsWithin(2 * self::GIBIBYTE),
        );
    }

    public function test_a_configured_held_size_is_kept_and_counted_for_each_connection(): void
    {
        $this->network->setMaxHeldRequestSize(16_777_216);

        self::assertSame(
            [72, true, 16_777_216, false],
            $this->limitsWithin(2 * self::GIBIBYTE),
        );
    }

    /**
     * @return array<string, array{int}>
     */
    public static function heldSizeTooLargeProvider(): array
    {
        return [
            'as large as the server memory' => [self::GIBIBYTE],
            'the largest integer' => [PHP_INT_MAX],
        ];
    }

    #[DataProvider('heldSizeTooLargeProvider')]
    public function test_one_connection_is_accepted_when_the_configured_held_size_does_not_fit(int $heldSize): void
    {
        $this->network->setMaxHeldRequestSize($heldSize);

        self::assertSame(
            [1, true, $heldSize, false],
            $this->limitsWithin(self::GIBIBYTE),
        );
    }

    public function test_one_configured_connection_is_still_limited_when_the_configured_held_size_does_not_fit(): void
    {
        $this->network
            ->setMaxConnections(1)
            ->setMaxHeldRequestSize(self::GIBIBYTE);

        self::assertTrue($this->capacityWithin(self::GIBIBYTE)->isLimitedByMemory($this->network));
    }

    public function test_requests_with_no_size_limit_are_counted_at_what_a_process_may_hold(): void
    {
        $this->network->setMaxRequestSize(0);

        self::assertSame(
            30,
            $this->capacityWithin(2 * self::GIBIBYTE)->maxConnections($this->network),
        );
    }

    public function test_a_held_size_with_no_limit_is_counted_at_what_a_process_may_hold(): void
    {
        $this->network->setMaxHeldRequestSize(0);

        self::assertSame(
            [30, true, 0, false],
            $this->limitsWithin(2 * self::GIBIBYTE),
        );
    }

    /**
     * @return array<string, array{int, int, ?int}>
     */
    public static function serverMemoryProvider(): array
    {
        return [
            'one connection' => [
                40_000_000,
                1_024,
                null,
            ],
            '256 MiB' => [
                268_435_456,
                1_024,
                null,
            ],
            '2 GiB' => [
                2 * self::GIBIBYTE,
                1_024,
                null,
            ],
            '2 GiB without a connection limit' => [
                2 * self::GIBIBYTE,
                0,
                null,
            ],
            '2 GiB with few connections' => [
                2 * self::GIBIBYTE,
                10,
                null,
            ],
            '2 GiB with a configured held size' => [
                2 * self::GIBIBYTE,
                1_024,
                10_000_000,
            ],
            '64 GiB' => [
                64 * self::GIBIBYTE,
                1_024,
                null,
            ],
        ];
    }

    #[DataProvider('serverMemoryProvider')]
    public function test_every_connection_holding_all_it_may_stays_within_the_server_memory(
        int $serverMemory,
        int $maxConnections,
        ?int $maxHeldRequestSize,
    ): void {
        $this->network->setMaxConnections($maxConnections);
        if ($maxHeldRequestSize !== null) {
            $this->network->setMaxHeldRequestSize($maxHeldRequestSize);
        }
        [$accepted, , $heldSize] = $this->limitsWithin($serverMemory);

        self::assertLessThanOrEqual(
            $serverMemory,
            self::BASELINE + $accepted * (self::CONNECTION_OVERHEAD + $heldSize),
        );
    }

    #[DataProvider('serverMemoryProvider')]
    public function test_every_connection_has_room_for_the_largest_request_to_arrive(
        int $serverMemory,
        int $maxConnections,
        ?int $maxHeldRequestSize,
    ): void {
        $this->network->setMaxConnections($maxConnections);
        if ($maxHeldRequestSize !== null) {
            $this->network->setMaxHeldRequestSize($maxHeldRequestSize);
        }

        self::assertGreaterThanOrEqual(
            HeldRequests::admissionCost($this->network->getMaxRequestSize()),
            $this->capacityWithin($serverMemory)->maxHeldRequestSize($this->network),
        );
    }

    /**
     * @return array{int, bool, int, bool}
     */
    private function limitsWithin(?int $serverMemory): array
    {
        $capacity = $this->capacityWithin($serverMemory);

        return [
            $capacity->maxConnections($this->network),
            $capacity->isLimitedByMemory($this->network),
            $capacity->maxHeldRequestSize($this->network),
            $capacity->sizesHeldRequests($this->network),
        ];
    }

    private function capacityWithin(
        ?int $serverMemory,
        bool $isCodeShared = false,
    ): ConnectionCapacity {
        $resources = new SystemResources(
            memoryLimit: new MemoryLimit(134_217_728),
            isCodeShared: $isCodeShared,
        );
        $resources->recordBaseline(self::BASELINE);

        return new ConnectionCapacity(
            new ServerMemory(
                resources: $resources,
                bytes: $serverMemory,
                isProcessPerConnection: true,
            ),
            new RequestBudget(resources: $resources),
        );
    }
}
