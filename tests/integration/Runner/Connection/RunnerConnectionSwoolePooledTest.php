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

use Tests\Integration\FreeDSx\Ldap\Runner\Concern\SwooleRunnerTrait;

final class RunnerConnectionSwoolePooledTest extends RunnerConnectionTestCase
{
    use SwooleRunnerTrait;

    public function testUnbindingFromAServerThatHasShutDownClosesTheClient(): void
    {
        self::markTestSkipped('Several Swoole workers cannot share a unix socket.');
    }

    protected static function runnerArgs(): array
    {
        return [
            '--runner=swoole',
            '--workers=2',
        ];
    }
}
