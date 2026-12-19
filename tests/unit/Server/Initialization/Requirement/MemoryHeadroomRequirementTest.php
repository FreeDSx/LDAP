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
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class MemoryHeadroomRequirementTest extends TestCase
{
    private const BASELINE = 18_000_000;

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

    private function largestRequestCost(): int
    {
        return HeldRequests::admissionCost($this->options->getNetworkConfig()->getMaxRequestSize());
    }

    private function subjectWith(?int $memoryLimit): MemoryHeadroomRequirement
    {
        $resources = new SystemResources(memoryLimit: new MemoryLimit($memoryLimit));
        $resources->recordBaseline(self::BASELINE);

        return new MemoryHeadroomRequirement(
            $this->options,
            $resources,
        );
    }
}
