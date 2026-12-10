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
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function pcntl_waitpid;
use function posix_kill;
use function sleep;

use const SIGKILL;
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
                static function (): void {
                    sleep(30);
                },
                function (int $pid): void {
                    $this->childPid = $pid;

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
                static function (): void {
                    sleep(30);
                },
                function (int $pid): void {
                    $this->childPid = $pid;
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
