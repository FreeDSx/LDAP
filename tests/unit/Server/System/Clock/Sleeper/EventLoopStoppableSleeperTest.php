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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Clock\Sleeper;

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\EventLoopStoppableSleeper;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;

final class EventLoopStoppableSleeperTest extends TestCase
{
    /**
     * Far longer than any test may take.
     */
    private const UNTIL_STOPPED = 3_600.0;

    private EventLoop $loop;

    private CallLog $log;

    private EventLoopStoppableSleeper $subject;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->log = new CallLog();
        $this->subject = new EventLoopStoppableSleeper($this->loop);
    }

    public function test_another_task_runs_until_the_time_is_over(): void
    {
        $this->loop->run(function (): void {
            $this->loop->spawn(fn() => $this->log->record('other task'));
            $this->subject->sleep(0.001);
            $this->log->record('sleeping task');
        });

        self::assertSame(
            ['other task', 'sleeping task'],
            $this->log->entries,
        );
    }

    public function test_one_stop_wakes_every_sleeping_task(): void
    {
        $this->loop->run(function (): void {
            foreach (['first', 'second'] as $name) {
                $this->loop->spawn(function () use ($name): void {
                    $this->subject->sleep(self::UNTIL_STOPPED);
                    $this->log->record($name);
                });
            }
            $this->loop->sleep(0.0);
            $this->log->record('stop');
            $this->subject->stop();
        });

        self::assertSame(
            ['stop', 'first', 'second'],
            $this->log->entries,
        );
    }

    public function test_a_sleep_after_a_stop_returns_at_once(): void
    {
        $this->subject->stop();
        $this->subject->stop();

        $this->loop->run(function (): void {
            $this->subject->sleep(self::UNTIL_STOPPED);
            $this->log->record('awake');
        });

        self::assertSame(
            ['awake'],
            $this->log->entries,
        );
    }
}
