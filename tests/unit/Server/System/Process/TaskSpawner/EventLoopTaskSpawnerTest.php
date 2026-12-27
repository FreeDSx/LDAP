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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\TaskSpawner;

use Error;
use Fiber;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;

final class EventLoopTaskSpawnerTest extends TestCase
{
    private EventLoop $loop;

    private RecordingLogger $logger;

    private CallLog $log;

    private EventLoopTaskSpawner $subject;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->logger = new RecordingLogger();
        $this->log = new CallLog();
        $this->subject = new EventLoopTaskSpawner(
            $this->loop,
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
        );
    }

    public function test_a_task_that_waits_holds_up_neither_its_spawner_nor_another_task(): void
    {
        $this->subject->runLoop(function (): void {
            $this->subject->spawn(function (): void {
                $this->loop->sleep(0.001);
                $this->log->record('waiting task');
            });
            $this->subject->spawn(fn() => $this->log->record('other task'));
            $this->log->record('spawner');
        });

        self::assertSame(
            ['spawner', 'other task', 'waiting task'],
            $this->log->entries,
        );
    }

    public function test_an_error_leaving_a_task_is_recorded_and_the_other_tasks_run_on(): void
    {
        $this->subject->runLoop(function (): void {
            $this->subject->spawn(static fn() => throw new Error('A task failed.'));
            $this->subject->spawn(function (): void {
                $this->loop->sleep(0.001);
                $this->log->record('other task');
            });
        });

        self::assertSame(
            [['other task'], [ServerEvent::TaskFailed->value], Error::class],
            [
                $this->log->entries,
                $this->logger->events(),
                $this->logger->records[0]['context'][EventContext::EXCEPTION_CLASS] ?? null,
            ],
        );
    }

    public function test_an_error_leaving_the_first_task_ends_the_loop(): void
    {
        $this->expectExceptionObject(new RuntimeException('The server cannot start.'));

        $this->subject->runLoop(static fn() => throw new RuntimeException('The server cannot start.'));
    }

    public function test_what_runs_as_a_task_ends_belongs_to_that_task_only(): void
    {
        $this->subject->runLoop(function (): void {
            $this->subject->onEnd(fn() => $this->log->record('first task ended'));
            $this->subject->spawn(function (): void {
                $this->subject->onEnd(fn() => $this->log->record('second task ended'));
                $this->subject->onEnd(fn() => $this->log->record('second task ended, again'));
                $this->log->record('second task');
            });
            $this->loop->sleep(0.001);
            $this->log->record('first task');
        });

        self::assertSame(
            [
                'second task',
                'second task ended',
                'second task ended, again',
                'first task',
                'first task ended',
            ],
            $this->log->entries,
        );
    }

    public function test_what_runs_as_a_task_ends_runs_after_an_error_too(): void
    {
        $this->subject->runLoop(function (): void {
            $this->subject->spawn(function (): void {
                $this->subject->onEnd(fn() => $this->log->record('ended'));

                throw new Error('A task failed.');
            });
        });

        self::assertSame(
            ['ended'],
            $this->log->entries,
        );
    }

    public function test_it_tells_its_tasks_from_a_fiber_of_another_library(): void
    {
        $isInTask = [];
        $record = function () use (&$isInTask): void {
            $isInTask[] = $this->subject->isInTask();
        };

        $record();
        (new Fiber($record))->start();
        $this->subject->runLoop(function () use ($record): void {
            $record();
            $this->subject->spawn($record);
        });

        self::assertSame(
            [false, false, true, true],
            $isInTask,
        );
    }

    public function test_only_a_spawned_task_can_have_something_run_as_it_ends(): void
    {
        $this->expectException(RuntimeException::class);

        $this->subject->onEnd(static function (): void {});
    }
}
