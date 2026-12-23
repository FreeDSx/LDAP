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

use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\Advisory\HeldRequestSizeAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class HeldRequestSizeAdvisoryTest extends TestCase
{
    private NetworkConfig $network;

    protected function setUp(): void
    {
        $this->network = new NetworkConfig();
    }

    /**
     * @return array<string, array{int}>
     */
    public static function tooSmallProvider(): array
    {
        return [
            'smaller than its bytes' => [1_000_000],
            'smaller than its bytes and elements' => [10_000_000],
            'one byte short' => [self::largestHeldByDefault() - 1],
        ];
    }

    #[DataProvider('tooSmallProvider')]
    public function test_it_warns_when_the_largest_request_allowed_holds_more_than_the_held_size(int $heldSize): void
    {
        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::HeldRequestSize,
                    [
                        'max_held_request_size' => $heldSize,
                        'max_request_size' => 2_621_440,
                    ],
                ),
            ],
            $this->advisoryFor($heldSize)->warnings(),
        );
    }

    public function test_it_does_not_warn_when_the_largest_request_allowed_fits_exactly(): void
    {
        self::assertSame(
            [],
            $this->advisoryFor(self::largestHeldByDefault())->warnings(),
        );
    }

    public function test_it_warns_when_requests_have_no_size_limit(): void
    {
        $this->network->setMaxRequestSize(0);

        self::assertCount(
            1,
            $this->advisoryFor(1_000_000_000)->warnings(),
        );
    }

    public function test_it_counts_one_element_for_every_two_bytes_when_elements_have_no_limit(): void
    {
        $this->network->setMaxRequestElements(0);
        $largestHeld = self::translatingSize()->largestHeld(
            $this->network->getMaxRequestSize(),
            0,
        );

        self::assertSame(
            [1, 0],
            [
                count($this->advisoryFor($largestHeld - 1)->warnings()),
                count($this->advisoryFor($largestHeld)->warnings()),
            ],
        );
    }

    public function test_it_does_not_warn_without_a_held_size_limit(): void
    {
        $this->network->setMaxRequestSize(0);

        self::assertSame(
            [],
            $this->advisoryFor(0)->warnings(),
        );
    }

    public function test_an_unset_held_size_is_half_of_what_the_memory_limit_leaves_once_the_server_is_ready(): void
    {
        $resources = new SystemResources(memoryLimit: new MemoryLimit(8_000_000));
        $advisory = new HeldRequestSizeAdvisory(
            $this->network,
            self::capacityWithin($resources),
            self::translatingSize(),
        );
        $resources->recordBaseline(6_000_000);

        self::assertSame(
            1_000_000,
            $advisory->warnings()[0]->context['max_held_request_size'] ?? null,
        );
    }

    public function test_it_does_not_warn_when_the_server_memory_leaves_each_connection_room_for_a_request_to_arrive(): void
    {
        self::assertSame(
            [],
            $this->advisoryWithin(2_147_483_648)->warnings(),
        );
    }

    public function test_it_warns_when_the_server_memory_leaves_a_connection_too_little_for_a_request_to_arrive(): void
    {
        self::assertSame(
            1_417_088,
            $this->advisoryWithin(14_000_000)->warnings()[0]->context['max_held_request_size'] ?? null,
        );
    }

    public function test_it_warns_when_requests_have_no_size_limit_within_the_server_memory(): void
    {
        $this->network->setMaxRequestSize(0);

        self::assertCount(
            1,
            $this->advisoryWithin(2_147_483_648)->warnings(),
        );
    }

    public function test_it_warns_when_requests_may_hold_any_amount_within_the_server_memory(): void
    {
        $this->network->setMaxHeldRequestSize(0);

        self::assertSame(
            0,
            $this->advisoryWithin(2_147_483_648)->warnings()[0]->context['max_held_request_size'] ?? null,
        );
    }

    public function test_it_warns_when_the_memory_limit_of_a_process_leaves_less_than_its_share_of_the_server_memory(): void
    {
        $advisory = $this->advisoryWithin(
            serverMemory: 68_719_476_736,
            memoryLimit: 67_108_864,
        );

        self::assertSame(
            33_554_432,
            $advisory->warnings()[0]->context['max_held_request_size'] ?? null,
        );
    }

    private static function largestHeldByDefault(): int
    {
        $network = new NetworkConfig();

        return self::translatingSize()->largestHeld(
            $network->getMaxRequestSize(),
            $network->getMaxRequestElements(),
        );
    }

    private static function translatingSize(): HeldRequestSize
    {
        return new HeldRequestSize(bytesPerSearchLeaf: HeldRequestSize::SQL_BYTES_PER_SEARCH_LEAF);
    }

    private function advisoryFor(int $heldSize): HeldRequestSizeAdvisory
    {
        $this->network->setMaxHeldRequestSize($heldSize);

        return new HeldRequestSizeAdvisory(
            $this->network,
            self::capacityWithin(new SystemResources()),
            self::translatingSize(),
        );
    }

    private function advisoryWithin(
        int $serverMemory,
        int $memoryLimit = 134_217_728,
    ): HeldRequestSizeAdvisory {
        return new HeldRequestSizeAdvisory(
            $this->network,
            self::capacityWithin(
                new SystemResources(
                    memoryLimit: new MemoryLimit($memoryLimit),
                    isCodeShared: false,
                ),
                $serverMemory,
            ),
            self::translatingSize(),
        );
    }

    private static function capacityWithin(
        SystemResources $resources,
        ?int $serverMemory = null,
    ): ConnectionCapacity {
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
