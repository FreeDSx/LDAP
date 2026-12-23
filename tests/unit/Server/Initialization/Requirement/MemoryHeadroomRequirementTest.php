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
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Server\Initialization\Requirement\MemoryHeadroomRequirement;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class MemoryHeadroomRequirementTest extends TestCase
{
    private const BASELINE = 18_000_000;

    private const CONNECTION_OVERHEAD = 12_582_912;

    private ServerOptions $options;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::defaults();
    }

    public function test_it_is_met_when_the_headroom_holds_a_request_of_the_largest_size_allowed(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subjectWith(self::BASELINE + $this->largestRequestCost())->assertMet();
    }

    public function test_it_refuses_a_headroom_one_byte_short_of_a_request_of_the_largest_size_allowed(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(sprintf(
            'The memory limit leaves %d bytes once the server is ready, too little to hold a request of the largest '
            . 'size allowed (2621440 bytes). Raise the memory limit to at least 29M, or lower the largest request '
            . 'size.',
            $this->largestRequestCost() - 1,
        ));

        $this->subjectWith(self::BASELINE + $this->largestRequestCost() - 1)->assertMet();
    }

    public function test_it_suggests_room_for_one_request_when_the_held_size_is_configured(): void
    {
        $this->options->getNetworkConfig()->setMaxHeldRequestSize(100_000_000);

        $this->expectExceptionMessage('Raise the memory limit to at least 23M');

        $this->subjectWith(self::BASELINE)->assertMet();
    }

    public function test_it_is_met_without_a_memory_limit(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subjectWith(null)->assertMet();
    }

    public function test_it_is_met_when_requests_have_no_size_limit(): void
    {
        $this->options->getNetworkConfig()->setMaxRequestSize(0);

        $this->expectNotToPerformAssertions();

        $this->subjectWith(self::BASELINE)->assertMet();
    }

    public function test_it_names_the_server_memory_limit_every_process_needs_when_the_limit_is_its_share(): void
    {
        $this->expectExceptionMessage('Raise the server memory limit to at least 87M');

        $this->subjectWith(
            20_000_000,
            serverMemory: 60_000_000,
            processes: 3,
        )->assertMet();
    }

    public function test_it_names_the_memory_limit_when_the_share_was_not_applied(): void
    {
        $this->expectExceptionMessage('Raise the memory limit to at least 29M');

        $this->subjectWith(
            20_000_000,
            serverMemory: 900_000_000,
            processes: 3,
        )->assertMet();
    }

    public function test_it_is_met_when_the_server_memory_holds_one_connection_and_its_largest_request(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subjectWith(
            134_217_728,
            serverMemory: self::BASELINE + self::CONNECTION_OVERHEAD + $this->largestRequestCost(),
            isProcessPerConnection: true,
        )->assertMet();
    }

    public function test_it_refuses_server_memory_one_byte_short_of_one_connection_and_its_largest_request(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(sprintf(
            'The server memory limit leaves %d bytes once the server is ready, less than the %d bytes one connection '
            . 'needs. Raise the server memory limit to at least 35M.',
            self::CONNECTION_OVERHEAD + $this->largestRequestCost() - 1,
            self::CONNECTION_OVERHEAD + $this->largestRequestCost(),
        ));

        $this->subjectWith(
            134_217_728,
            serverMemory: self::BASELINE + self::CONNECTION_OVERHEAD + $this->largestRequestCost() - 1,
            isProcessPerConnection: true,
        )->assertMet();
    }

    public function test_it_does_not_refuse_a_configured_held_size_the_server_memory_cannot_hold(): void
    {
        $this->options->getNetworkConfig()->setMaxHeldRequestSize(1_000_000_000);

        $this->expectNotToPerformAssertions();

        $this->subjectWith(
            134_217_728,
            serverMemory: 268_435_456,
            isProcessPerConnection: true,
        )->assertMet();
    }

    private function largestRequestCost(): int
    {
        return HeldRequests::admissionCost($this->options->getNetworkConfig()->getMaxRequestSize());
    }

    private function subjectWith(
        ?int $memoryLimit,
        ?int $serverMemory = null,
        int $processes = 1,
        bool $isProcessPerConnection = false,
    ): MemoryHeadroomRequirement {
        $resources = new SystemResources(
            memoryLimit: new MemoryLimit($memoryLimit),
            isCodeShared: false,
        );
        $resources->recordBaseline(self::BASELINE);

        return new MemoryHeadroomRequirement(
            $this->options,
            $resources,
            new ServerMemory(
                $resources,
                $serverMemory,
                $processes,
                $isProcessPerConnection,
            ),
        );
    }
}
