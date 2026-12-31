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
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Child\ChildReporter;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\RequiresOperatingSystemTrait;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\StoredMetrics;

use function pcntl_signal;
use function pcntl_signal_dispatch;
use function posix_getpid;

use const SIG_DFL;
use const SIGUSR2;

final class ChildProcessTest extends TestCase
{
    use RequiresExtensionsTrait;
    use RequiresOperatingSystemTrait;

    private ChildProcess $subject;

    protected function setUp(): void
    {
        $this->subject = new ChildProcess(9001);
    }

    public function test_it_should_get_the_pid(): void
    {
        self::assertSame(
            9001,
            $this->subject->getPid(),
        );
    }

    public function test_the_reporter_is_null_by_default(): void
    {
        self::assertNull($this->subject->getReporter());
    }

    public function test_it_should_get_the_reporter_when_present(): void
    {
        $this->requireUnix('UNIX socket pairs are unavailable on Windows; the channel is Linux/PCNTL-only.');

        $rollup = (new StoredMetrics())->rollup();
        $reporter = new ChildReporter(
            $rollup->openChannel(),
            $rollup,
        );

        $subject = new ChildProcess(
            9002,
            $reporter,
        );

        self::assertSame(
            $reporter,
            $subject->getReporter(),
        );
    }

    public function test_a_child_that_was_already_reaped_ended_in_an_unknown_way_and_gets_no_more_signals(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $signals = [];
        pcntl_signal(
            SIGUSR2,
            static function (int $signal) use (&$signals): void {
                $signals[] = $signal;
            },
        );
        $subject = new ChildProcess(posix_getpid());

        try {
            $subject->signal(SIGUSR2);
            pcntl_signal_dispatch();
            $exit = $subject->reap();
            $subject->signal(SIGUSR2);
            pcntl_signal_dispatch();
        } finally {
            pcntl_signal(
                SIGUSR2,
                SIG_DFL,
            );
        }

        self::assertEquals(
            new ChildExit(),
            $exit,
        );
        self::assertSame(
            [SIGUSR2],
            $signals,
        );
    }
}
