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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Connection;

use PHPUnit\Framework\Attributes\Group;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\FiberPoolRunnerTrait;

#[Group('runner-twin-fiber')]
final class RunnerConnectionFiberPooledTest extends RunnerConnectionTestCase
{
    use FiberPoolRunnerTrait;

    public function testAConnectionClosedForARequestTakingTooLongIsCountedInTheMonitor(): void
    {
        self::markTestSkipped('Each worker still counts only its own connections in the monitor.');
    }
}
