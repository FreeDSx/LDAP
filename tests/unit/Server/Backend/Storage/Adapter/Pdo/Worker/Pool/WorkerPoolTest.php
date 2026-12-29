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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool;

use FreeDSx\EventLoop\Channel;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\Worker;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerStarter;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;

final class WorkerPoolTest extends TestCase
{
    private EventLoop $loop;

    private WorkerStarter&MockObject $starter;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->starter = $this->createMock(WorkerStarter::class);
    }

    public function test_nobody_keeps_waiting_when_a_lost_worker_cannot_be_replaced(): void
    {
        $this->startOnlyOnce($this->createMock(Worker::class));
        $subject = $this->pool(maxWorkers: 1);
        $log = new CallLog();

        $this->loop->run(function () use ($subject, $log): void {
            $lost = $subject->take();
            foreach (['first', 'second'] as $name) {
                $this->loop->spawn(function () use ($subject, $log, $name): void {
                    try {
                        $subject->take();
                    } catch (QueryException) {
                        $log->record($name);
                    }
                });
            }
            $this->loop->sleep(0.0);
            $subject->release($lost);
        });

        self::assertSame(
            ['first', 'second'],
            $log->entries,
        );
    }

    public function test_the_worker_in_use_is_waited_for_when_no_other_one_can_start(): void
    {
        $worker = $this->createMock(Worker::class);
        $worker
            ->method('isUsable')
            ->willReturn(true);
        $refused = $this->startOnlyOnce($worker);
        $subject = $this->pool(maxWorkers: 2);
        $next = null;

        $this->loop->run(function () use ($subject, $refused, &$next): void {
            $lent = $subject->take();
            $this->loop->spawn(function () use ($subject, &$next): void {
                $next = $subject->take();
            });
            $refused->pop(5.0);
            $subject->release($lent);
        });

        self::assertSame(
            $worker,
            $next,
        );
    }

    /**
     * @return Channel<true> Told of every start that is refused.
     */
    private function startOnlyOnce(Worker $worker): Channel
    {
        /** @var Channel<true> $refused */
        $refused = new Channel($this->loop);
        $isStarted = false;
        $this->starter
            ->method('start')
            ->willReturnCallback(static function () use ($worker, $refused, &$isStarted): Worker {
                if (!$isStarted) {
                    $isStarted = true;

                    return $worker;
                }
                $refused->push(true);

                throw new QueryException(
                    'Too many processes.',
                    [QueryException::NOT_CONNECTED],
                );
            });

        return $refused;
    }

    private function pool(int $maxWorkers): WorkerPool
    {
        return new WorkerPool(
            $this->starter,
            $this->loop,
            FrozenClock::fromString('2026-01-01 00:00:00'),
            $maxWorkers,
        );
    }
}
