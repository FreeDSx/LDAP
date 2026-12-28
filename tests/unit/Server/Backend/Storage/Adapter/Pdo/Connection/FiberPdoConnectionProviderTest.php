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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use Fiber;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\FiberPdoConnectionProvider;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SharedPdoConnectionProvider;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PDO;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;

final class FiberPdoConnectionProviderTest extends TestCase
{
    private EventLoop $loop;

    private EventLoopTaskSpawner $tasks;

    private PDO $initial;

    /**
     * @var list<PDO>
     */
    private array $closed = [];

    private FiberPdoConnectionProvider $subject;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->tasks = new EventLoopTaskSpawner($this->loop);
        $this->initial = new PDO('sqlite::memory:');
        $this->subject = new FiberPdoConnectionProvider(
            new SharedPdoConnectionProvider($this->initial),
            new PdoConnectionPool(
                static fn(): PDO => new PDO('sqlite::memory:'),
                FrozenClock::fromString('2026-01-01 00:00:00'),
            ),
            $this->tasks,
        );
        $this->subject->onConnectionClosed(function (PDO $pdo): void {
            $this->closed[] = $pdo;
        });
    }

    public function test_the_initial_connection_serves_what_runs_outside_of_a_task(): void
    {
        self::assertSame(
            $this->initial,
            $this->subject->get(),
        );
    }

    public function test_the_initial_connection_serves_a_fiber_of_another_library(): void
    {
        $fiber = new Fiber(fn(): PDO => $this->subject->get());

        $fiber->start();

        self::assertSame(
            $this->initial,
            $fiber->getReturn(),
        );
    }

    public function test_each_task_keeps_a_connection_and_transaction_state_of_its_own(): void
    {
        $kept = [];
        $connections = [];
        $states = [];

        $this->tasks->runLoop(function () use (&$kept, &$connections, &$states): void {
            for ($task = 0; $task < 2; $task++) {
                $this->tasks->spawn(function () use (&$kept, &$connections, &$states): void {
                    $connection = $this->subject->get();
                    $connections[] = $connection;
                    $states[] = $this->subject->txState();
                    $this->loop->sleep(0.001);
                    $kept[] = $this->subject->get() === $connection;
                });
            }
        });

        self::assertSame(
            [true, true],
            $kept,
        );
        self::assertNotSame(
            $connections[0],
            $connections[1],
        );
        self::assertNotSame(
            $states[0],
            $states[1],
        );
    }

    public function test_a_released_connection_serves_the_next_task_that_asks(): void
    {
        $connections = [];

        $this->tasks->runLoop(function () use (&$connections): void {
            $this->tasks->spawn(function () use (&$connections): void {
                $connections[] = $this->subject->get();
                $this->subject->release();
                $this->loop->sleep(0.001);
            });
            $this->tasks->spawn(function () use (&$connections): void {
                $connections[] = $this->subject->get();
            });
        });

        self::assertCount(
            2,
            $connections,
        );
        self::assertSame(
            $connections[0],
            $connections[1],
        );
    }

    public function test_a_task_that_released_its_connection_does_not_share_the_next_one(): void
    {
        $connections = [];

        $this->tasks->runLoop(function () use (&$connections): void {
            $this->subject->get();
            $this->subject->release();
            $this->subject->release();
            $connections[] = $this->subject->get();
            $this->tasks->spawn(function () use (&$connections): void {
                $connections[] = $this->subject->get();
            });
            $this->loop->sleep(0.0);
        });

        self::assertCount(
            2,
            $connections,
        );
        self::assertNotSame(
            $connections[0],
            $connections[1],
        );
    }

    public function test_the_connection_of_a_task_that_ended_serves_the_next(): void
    {
        $connections = [];
        $use = function () use (&$connections): void {
            $connections[] = $this->subject->get();
        };

        $this->tasks->runLoop($use);
        $this->tasks->runLoop($use);

        self::assertSame(
            $connections[0],
            $connections[1],
        );
        self::assertSame(
            [],
            $this->closed,
        );
    }

    public function test_a_transaction_open_as_its_task_ends_closes_the_connection(): void
    {
        $opened = null;

        $this->tasks->runLoop(function () use (&$opened): void {
            $opened = $this->subject->get();
            $this->subject->txState()->depth = 1;
        });

        self::assertSame(
            [$opened],
            $this->closed,
        );
    }

    public function test_a_release_outside_of_a_task_keeps_the_initial_connection(): void
    {
        $this->subject->release();

        self::assertSame(
            $this->initial,
            $this->subject->get(),
        );
    }

    public function test_a_discarded_connection_is_replaced_on_its_next_use_in_the_task(): void
    {
        $first = null;
        $next = null;

        $this->tasks->runLoop(function () use (&$first, &$next): void {
            $first = $this->subject->get();
            $this->subject->discard();
            $next = $this->subject->get();
        });

        self::assertNotSame(
            $first,
            $next,
        );
        self::assertSame(
            [$first],
            $this->closed,
        );
    }

    public function test_a_read_apart_leaves_the_connection_of_the_task_in_place(): void
    {
        $result = [];

        $this->tasks->runLoop(function () use (&$result): void {
            $held = $this->subject->get();
            $this->subject->txState()->depth = 1;
            $apart = $this->subject->apart(fn(): PDO => $this->subject->get());
            $result = [
                $apart === $held,
                $this->subject->get() === $held,
                $this->subject->txState()->depth,
            ];
            $this->subject->txState()->depth = 0;
        });

        self::assertSame(
            [false, true, 1],
            $result,
        );
    }

    public function test_a_reset_in_a_task_leaves_the_initial_connection_in_place(): void
    {
        $this->tasks->runLoop(function (): void {
            $this->subject->get();
            $this->subject->reset();
        });

        self::assertSame(
            $this->initial,
            $this->subject->get(),
        );
    }
}
