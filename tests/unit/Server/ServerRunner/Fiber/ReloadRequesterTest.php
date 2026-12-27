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

final class ReloadRequesterTest extends TestCase
{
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
        $this->subject->reloadWith(fn() => $this->log->record('reload'));

        $this->tasks->runLoop(function (): void {
            $this->subject->request();
            $this->subject->request();
            $this->log->record('requested');
        });

        self::assertSame(
            ['requested', 'reload'],
            $this->log->entries,
        );
    }

    public function test_a_request_made_during_a_reload_has_one_more_follow_it(): void
    {
        $this->subject->reloadWith(function (): void {
            $this->log->record('start');
            $this->loop->sleep(0.001);
            $this->log->record('end');
        });

        $this->tasks->runLoop(function (): void {
            $this->subject->request();
            $this->loop->sleep(0.0);
            $this->subject->request();
            $this->subject->request();
        });

        self::assertSame(
            ['start', 'end', 'start', 'end'],
            $this->log->entries,
        );
    }

    public function test_a_reload_that_failed_keeps_none_from_running_later(): void
    {
        $this->subject->reloadWith(function (): void {
            $this->log->record('reload');

            throw new Error('The reload failed.');
        });

        $this->tasks->runLoop(function (): void {
            $this->subject->request();
            $this->loop->sleep(0.001);
            $this->subject->request();
        });

        self::assertSame(
            ['reload', 'reload'],
            $this->log->entries,
        );
    }
}
