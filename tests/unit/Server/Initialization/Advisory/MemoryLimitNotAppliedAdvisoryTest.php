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

use FreeDSx\Ldap\Server\Initialization\Advisory\MemoryLimitNotAppliedAdvisory;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use PHPUnit\Framework\TestCase;

final class MemoryLimitNotAppliedAdvisoryTest extends TestCase
{
    public function test_it_warns_when_the_limit_in_effect_is_not_the_one_asked_for(): void
    {
        self::assertEquals(
            [
                InitializationWarning::concurrencyLimited(
                    ConcurrencyLimitReason::MemoryLimitNotApplied,
                    [
                        'memory_limit' => 134_217_728,
                        'requested_memory_limit' => 268_435_456,
                    ],
                ),
            ],
            self::advisoryFor(536_870_912)->warnings(),
        );
    }

    public function test_it_does_not_warn_when_the_limit_in_effect_is_the_one_asked_for(): void
    {
        self::assertSame(
            [],
            self::advisoryFor(268_435_456)->warnings(),
        );
    }

    public function test_it_does_not_warn_when_no_memory_is_set_for_the_server(): void
    {
        self::assertSame(
            [],
            self::advisoryFor(null)->warnings(),
        );
    }

    private static function advisoryFor(?int $serverMemory): MemoryLimitNotAppliedAdvisory
    {
        $resources = new SystemResources(memoryLimit: new MemoryLimit(134_217_728));

        return new MemoryLimitNotAppliedAdvisory(
            new ServerMemory(
                $resources,
                $serverMemory,
                2,
            ),
            $resources,
        );
    }
}
