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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber;

use Error;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ReloadRequester;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\TaskMemoryTrait;

final class ReloadRequesterTest extends TestCase
{
    use TaskMemoryTrait;

    private EventLoop $loop;

    private EventLoopTaskSpawner $tasks;

    private CallLog $log;

    private ReloadRequester $subject;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->tasks = new EventLoopTaskSpawner($this->loop);
        $this->log = new CallLog();
        $this->subject = new ReloadRequester($this->tasks);
    }

    public function test_requests_made_before_a_reload_starts_share_it(): void
    {
        $this->tasks->runLoop(function (): void {
            $this->subject->start(fn() => $this->log->record('reload'));
            $this->subject->request();
            $this->subject->request();
            $this->log->record('requested');
            $this->subject->stop();
        });

        self::assertSame(
            ['requested', 'reload'],
            $this->log->entries,
        );
    }

    public function test_a_request_made_during_a_reload_has_one_more_follow_it(): void
    {
        $this->tasks->runLoop(function (): void {
            $this->subject->start(function (): void {
                $this->log->record('start');
                $this->loop->sleep(0.001);
                $this->log->record('end');
            });
            $this->subject->request();
            $this->loop->sleep(0.0);
            $this->subject->request();
            $this->subject->request();
            $this->subject->stop();
        });

        self::assertSame(
            ['start', 'end', 'start', 'end'],
            $this->log->entries,
        );
    }

    public function test_a_reload_that_failed_keeps_none_from_running_later(): void
    {
        $this->tasks->runLoop(function (): void {
            $this->subject->start(function (): void {
                $this->log->record('reload');

                throw new Error('The reload failed.');
            });
            $this->subject->request();
            $this->loop->sleep(0.001);
            $this->subject->request();
            $this->subject->stop();
        });

        self::assertSame(
            ['reload', 'reload'],
            $this->log->entries,
        );
    }

    public function test_a_reload_needs_no_memory_for_a_new_task(): void
    {
        $this->tasks->runLoop(function (): void {
            $this->subject->start(fn() => $this->log->record('reload'));
            self::withoutMemoryForTasks(function (): void {
                $this->subject->request();
                $this->loop->sleep(0.001);
            });
            $this->subject->stop();
        });

        self::assertSame(
            ['reload'],
            $this->log->entries,
        );
    }

    public function test_a_request_made_before_it_starts_is_left_out(): void
    {
        $this->subject->request();

        $this->tasks->runLoop(function (): void {
            $this->subject->start(fn() => $this->log->record('reload'));
            $this->loop->sleep(0.001);
            $this->log->record('started');
            $this->subject->request();
            $this->subject->stop();
        });

        self::assertSame(
            ['started', 'reload'],
            $this->log->entries,
        );
    }
}
