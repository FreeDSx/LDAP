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
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskNotStartedException;
use FreeDSx\Ldap\Server\System\Resources\SpareMemory;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\TaskMemoryTrait;

final class EventLoopTaskSpawnerTest extends TestCase
{
    use TaskMemoryTrait;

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

    public function test_a_task_can_wait_for_what_another_one_hands_it(): void
    {
        $this->subject->runLoop(function (): void {
            $channel = $this->subject->channel();
            $this->subject->spawn(function () use ($channel): void {
                $this->log->record('waiting');
                $channel->pop();
                $this->log->record('received');
            });
            $this->subject->spawn(function () use ($channel): void {
                $this->log->record('handing over');
                $channel->push(true);
            });
        });

        self::assertSame(
            ['waiting', 'handing over', 'received'],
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

    public function test_what_runs_at_the_end_of_the_loop_waits_for_every_task(): void
    {
        $this->subject->onLoopEnd(fn() => $this->log->record('loop ended'));

        $this->subject->runLoop(function (): void {
            $this->subject->spawn(function (): void {
                $this->loop->sleep(0.001);
                $this->log->record('last task');
            });
        });

        self::assertSame(
            ['last task', 'loop ended'],
            $this->log->entries,
        );
    }

    public function test_what_runs_at_the_end_of_the_loop_runs_when_the_first_task_fails_too(): void
    {
        $this->subject->onLoopEnd(fn() => $this->log->record('loop ended'));

        try {
            $this->subject->runLoop(static fn() => throw new RuntimeException('The server cannot start.'));
        } catch (RuntimeException) {
            $this->log->record('failure seen');
        }

        self::assertSame(
            ['loop ended', 'failure seen'],
            $this->log->entries,
        );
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

    public function test_a_task_without_memory_is_refused_and_the_others_run_on(): void
    {
        $this->subject->runLoop(function (): void {
            $this->subject->spawn(fn() => $this->log->record('other task'));
            self::withoutMemoryForTasks($this->spawnUnlessRefused(...));
        });

        self::assertSame(
            ['refused', 'other task'],
            $this->log->entries,
        );
    }

    public function test_a_task_is_refused_while_little_memory_is_left_for_the_others(): void
    {
        $spareMemory = $this->createMock(SpareMemory::class);
        $spareMemory
            ->method('hasRoomForTask')
            ->willReturn(false);
        $this->subject = new EventLoopTaskSpawner(
            $this->loop,
            spareMemory: $spareMemory,
        );

        $this->subject->runLoop($this->spawnUnlessRefused(...));

        self::assertSame(
            ['refused'],
            $this->log->entries,
        );
    }

    public function test_a_waiting_task_does_its_work_in_order_and_ends_once_stopped(): void
    {
        $this->subject->runLoop(function (): void {
            $waiting = $this->subject->spawnWaiting();
            $waiting->run(function (): void {
                $this->loop->sleep(0.001);
                $this->log->record('first');
            });
            $waiting->run(fn() => $this->log->record('second'));
            $this->loop->sleep(0.01);
            $waiting->run(fn() => $this->log->record('third'));
            $waiting->stop();
            $this->log->record('stopped');
        });

        self::assertSame(
            ['first', 'second', 'stopped', 'third'],
            $this->log->entries,
        );
    }

    public function test_a_waiting_task_needs_no_memory_for_a_new_one(): void
    {
        $this->subject->runLoop(function (): void {
            $waiting = $this->subject->spawnWaiting();
            self::withoutMemoryForTasks(function () use ($waiting): void {
                $waiting->run(fn() => $this->log->record('done'));
                $this->loop->sleep(0.001);
            });
            $waiting->stop();
        });

        self::assertSame(
            ['done'],
            $this->log->entries,
        );
    }

    public function test_each_work_of_a_waiting_task_ends_on_its_own_even_after_an_error(): void
    {
        $this->subject->runLoop(function (): void {
            $waiting = $this->subject->spawnWaiting();
            $waiting->run(function (): void {
                $this->subject->onEnd(fn() => $this->log->record('first ended'));

                throw new Error('The work failed.');
            });
            $waiting->run(fn() => $this->log->record('second'));
            $waiting->stop();
        });

        self::assertSame(
            [['first ended', 'second'], [ServerEvent::TaskFailed->value]],
            [$this->log->entries, $this->logger->events()],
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

    private function spawnUnlessRefused(): void
    {
        try {
            $this->subject->spawn(fn() => $this->log->record('started'));
        } catch (TaskNotStartedException) {
            $this->log->record('refused');
        }
    }
}
