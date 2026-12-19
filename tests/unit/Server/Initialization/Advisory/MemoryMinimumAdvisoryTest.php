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

use FreeDSx\Ldap\Server\Initialization\Advisory\MemoryMinimumAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use PHPUnit\Framework\TestCase;

final class MemoryMinimumAdvisoryTest extends TestCase
{
    public function test_it_warns_when_the_memory_limit_is_below_the_recommended_minimum(): void
    {
        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::MemoryBelowMinimum,
                    [
                        'memory_limit' => 67_108_864,
                        'recommended_memory_limit' => 134_217_728,
                    ],
                ),
            ],
            (new MemoryMinimumAdvisory(new MemoryLimit(67_108_864)))->warnings(),
        );
    }

    public function test_it_does_not_warn_at_the_recommended_minimum(): void
    {
        self::assertSame(
            [],
            (new MemoryMinimumAdvisory(new MemoryLimit(134_217_728)))->warnings(),
        );
    }

    public function test_it_does_not_warn_without_a_memory_limit(): void
    {
        self::assertSame(
            [],
            (new MemoryMinimumAdvisory(new MemoryLimit(null)))->warnings(),
        );
    }
}
