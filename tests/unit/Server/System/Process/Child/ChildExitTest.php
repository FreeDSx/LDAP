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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\Child;

use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use const SIGKILL;

final class ChildExitTest extends TestCase
{
    use RequiresExtensionsTrait;

    protected function setUp(): void
    {
        $this->requirePcntl();
    }

    public function test_a_child_that_exited_reports_its_exit_code(): void
    {
        self::assertEquals(
            new ChildExit(exitCode: 70),
            ChildExit::fromStatus(70 << 8),
        );
    }

    public function test_a_child_ended_by_a_signal_reports_the_signal(): void
    {
        self::assertEquals(
            new ChildExit(signal: SIGKILL),
            ChildExit::fromStatus(SIGKILL),
        );
    }
}
