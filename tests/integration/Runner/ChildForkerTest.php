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

namespace Tests\Integration\FreeDSx\Ldap\Runner;

use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function in_array;
use function is_array;
use function pcntl_sigprocmask;
use function pcntl_waitpid;
use function posix_kill;
use function sleep;

use const SIG_UNBLOCK;
use const SIGKILL;
use const SIGTERM;
use const SIGUSR2;
use const WNOHANG;

final class ChildForkerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private ChildForker $subject;

    private ?int $childPid = null;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->subject = new ChildForker();
    }

    protected function tearDown(): void
    {
        if ($this->childPid === null) {
            return;
        }

        $status = 0;
        @posix_kill(
            $this->childPid,
            SIGKILL,
        );
        pcntl_waitpid(
            $this->childPid,
            $status,
        );
    }

    public function test_a_child_the_parent_fails_to_track_is_killed_and_reaped(): void
    {
        try {
            $this->subject->start(
                'child',
                static function (): void {
                    sleep(30);
                },
                function (ChildProcess $child): void {
                    $this->childPid = $child->getPid();

                    throw new RuntimeException('The parent could not track the child.');
                },
                static function (): void {},
            );
        } catch (RuntimeException) {
        }

        self::assertSame(
            -1,
            $this->childStatus(),
        );
    }

    public function test_a_tracked_child_keeps_running_when_the_parents_later_work_fails(): void
    {
        try {
            $this->subject->start(
                'child',
                static function (): void {
                    sleep(30);
                },
                function (ChildProcess $child): void {
                    $this->childPid = $child->getPid();
                },
                static function (): void {
                    throw new RuntimeException('The parent failed after tracking the child.');
                },
            );
        } catch (RuntimeException) {
        }

        self::assertSame(
            0,
            $this->childStatus(),
        );
    }

    public function test_a_fork_while_the_signals_are_held_leaves_them_held_until_the_hold_ends(): void
    {
        $heldAfterFork = $this->subject->withSignalsHeld(function (): bool {
            $this->subject->start(
                'child',
                static function (): void {
                    sleep(30);
                },
                function (ChildProcess $child): void {
                    $this->childPid = $child->getPid();
                },
                static function (): void {},
            );

            return $this->isTermBlocked();
        });

        self::assertSame(
            [true, false],
            [
                $heldAfterFork,
                $this->isTermBlocked(),
            ],
        );
    }

    public function test_a_fork_releases_the_signals_it_held(): void
    {
        $this->subject->start(
            'child',
            static function (): void {
                sleep(30);
            },
            function (ChildProcess $child): void {
                $this->childPid = $child->getPid();
            },
            static function (): void {},
        );

        self::assertFalse($this->isTermBlocked());
    }

    private function isTermBlocked(): bool
    {
        $current = [];
        pcntl_sigprocmask(
            SIG_UNBLOCK,
            [SIGUSR2],
            $current,
        );

        return is_array($current) && in_array(
            SIGTERM,
            $current,
            true,
        );
    }

    /**
     * The child's pid once it was reaped, 0 while it still runs, or -1 when it is no longer a child to reap.
     */
    private function childStatus(): int
    {
        $status = 0;

        return pcntl_waitpid(
            (int) $this->childPid,
            $status,
            WNOHANG,
        );
    }
}
