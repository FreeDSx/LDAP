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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer;

use Closure;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\EventLoopWriterQueue;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriteScope;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;

final class EventLoopWriterQueueTest extends TestCase
{
    private EventLoop $loop;

    private EventLoopTaskSpawner $tasks;

    private CallLog $log;

    private EventLoopWriterQueue $subject;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->tasks = new EventLoopTaskSpawner($this->loop);
        $this->log = new CallLog();
        $this->subject = $this->queueStoringWith(function (Closure $batch): void {
            $this->log->record('begin');
            $batch();
            $this->log->record('commit');
        });
    }

    public function test_writes_run_one_after_another_and_those_that_wait_share_a_transaction(): void
    {
        $this->tasks->runLoop(function (): void {
            foreach (['first', 'second', 'third'] as $name) {
                $this->tasks->spawn(fn() => $this->subject->run(fn() => $this->write($name)));
            }
        });

        self::assertSame(
            [
                'first started',
                'first ended',
                'begin',
                'second started',
                'second ended',
                'third started',
                'third ended',
                'commit',
            ],
            $this->log->entries,
        );
    }

    public function test_each_write_is_answered_with_its_own_result(): void
    {
        $results = [];

        $this->tasks->runLoop(function () use (&$results): void {
            foreach (['first', 'second', 'third'] as $name) {
                $this->tasks->spawn(function () use ($name, &$results): void {
                    $results[$name] = $this->subject->run(function () use ($name): string {
                        $this->write($name);

                        return "$name result";
                    });
                });
            }
        });

        self::assertSame(
            [
                'first' => 'first result',
                'second' => 'second result',
                'third' => 'third result',
            ],
            $results,
        );
    }

    public function test_a_write_that_fails_leaves_the_others_in_its_transaction_alone(): void
    {
        $this->tasks->runLoop(function (): void {
            $this->tasks->spawn(fn() => $this->recordOutcomeOf('first'));
            $this->tasks->spawn(fn() => $this->recordOutcomeOf(
                'second',
                new RuntimeException('Refused.'),
            ));
            $this->tasks->spawn(fn() => $this->recordOutcomeOf('third'));
        });

        self::assertSame(
            [
                'first stored',
                'begin',
                'commit',
                'second failed: Refused.',
                'third stored',
            ],
            $this->log->entries,
        );
    }

    public function test_every_write_fails_with_the_transaction_they_share_and_a_later_one_runs(): void
    {
        $this->subject = $this->queueStoringWith(static function (Closure $batch): void {
            $batch();

            throw new RuntimeException('The disk is full.');
        });

        $this->tasks->runLoop(function (): void {
            foreach (['first', 'second', 'third'] as $name) {
                $this->tasks->spawn(fn() => $this->recordOutcomeOf($name));
            }
        });
        $this->tasks->runLoop(fn() => $this->recordOutcomeOf('fourth'));

        self::assertSame(
            [
                'first stored',
                'second failed: The disk is full.',
                'third failed: The disk is full.',
                'fourth stored',
            ],
            $this->log->entries,
        );
    }

    public function test_a_transaction_that_runs_again_answers_with_what_the_last_run_gave(): void
    {
        $results = [];
        $this->subject = $this->queueStoringWith(static function (Closure $batch): void {
            $batch();
            $batch();
        });

        $this->tasks->runLoop(function () use (&$results): void {
            $this->tasks->spawn(fn() => $this->subject->run(fn() => $this->loop->sleep(0.001)));
            $this->tasks->spawn(function () use (&$results): void {
                $results[] = $this->subject->run(function (): string {
                    $this->log->record('run');
                    if ($this->log->entries === ['run']) {
                        throw new RuntimeException('Only the first run fails.');
                    }

                    return 'result of the second run';
                });
            });
            $this->tasks->spawn(fn() => $this->subject->run(fn() => $this->loop->sleep(0.0)));
        });

        self::assertSame(
            ['result of the second run'],
            $results,
        );
    }

    public function test_only_the_task_that_writes_is_the_writer(): void
    {
        $this->tasks->runLoop(function (): void {
            $this->tasks->spawn(fn() => $this->subject->run(function (): void {
                $this->recordWhetherWriter('writing task');
                $this->loop->sleep(0.001);
            }));
            $this->tasks->spawn(fn() => $this->recordWhetherWriter('other task'));
        });
        $this->tasks->runLoop(fn() => $this->recordWhetherWriter('after the write'));

        self::assertSame(
            [
                'writing task: writer',
                'other task: not the writer',
                'after the write: not the writer',
            ],
            $this->log->entries,
        );
    }

    public function test_a_write_outside_of_a_task_runs_in_place(): void
    {
        $result = $this->subject->run(function (): string {
            $this->recordWhetherWriter('outside');

            return 'result';
        });

        self::assertSame(
            'result',
            $result,
        );
        self::assertSame(
            ['outside: not the writer'],
            $this->log->entries,
        );
    }

    /**
     * @param Closure(Closure(): void): void $inOneTransaction
     */
    private function queueStoringWith(Closure $inOneTransaction): EventLoopWriterQueue
    {
        return new EventLoopWriterQueue(
            $this->tasks,
            new WriteScope(),
            $inOneTransaction,
        );
    }

    private function write(string $name): void
    {
        $this->log->record("$name started");
        $this->loop->sleep(0.001);
        $this->log->record("$name ended");
    }

    private function recordOutcomeOf(
        string $name,
        ?RuntimeException $failure = null,
    ): void {
        try {
            $this->subject->run(function () use ($failure): void {
                $this->loop->sleep(0.001);
                if ($failure !== null) {
                    throw $failure;
                }
            });
            $this->log->record("$name stored");
        } catch (RuntimeException $e) {
            $this->log->record("$name failed: {$e->getMessage()}");
        }
    }

    private function recordWhetherWriter(string $name): void
    {
        $this->log->record($name . ($this->subject->isWriter() ? ': writer' : ': not the writer'));
    }
}
