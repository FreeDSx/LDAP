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
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PDO;
use PHPUnit\Framework\TestCase;

final class FiberPdoConnectionProviderTest extends TestCase
{
    private EventLoop $loop;

    private EventLoopTaskSpawner $tasks;

    private PDO $initial;

    /**
     * @var list<PDO>
     */
    private array $released = [];

    private FiberPdoConnectionProvider $subject;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->tasks = new EventLoopTaskSpawner($this->loop);
        $this->initial = new PDO('sqlite::memory:');
        $this->subject = new FiberPdoConnectionProvider(
            $this->initial,
            static fn(): PDO => new PDO('sqlite::memory:'),
            $this->tasks,
        );
        $this->subject->onConnectionReleased(function (PDO $pdo): void {
            $this->released[] = $pdo;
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

    public function test_a_connection_is_released_once_its_task_ends(): void
    {
        $opened = null;
        $releasedBefore = null;

        $this->tasks->runLoop(function () use (&$opened, &$releasedBefore): void {
            $opened = $this->subject->get();
            $releasedBefore = $this->released;
        });

        self::assertSame(
            [[], [$opened]],
            [$releasedBefore, $this->released],
        );
    }

    public function test_a_task_using_no_connection_releases_none(): void
    {
        $this->tasks->runLoop(static function (): void {});

        self::assertSame(
            [],
            $this->released,
        );
    }

    public function test_a_listener_added_later_hears_of_the_connections_already_open(): void
    {
        $heard = [];

        $this->tasks->runLoop(function () use (&$heard): void {
            $this->subject->get();
            $this->subject->onConnectionReleased(static function (PDO $pdo) use (&$heard): void {
                $heard[] = $pdo;
            });
        });

        self::assertSame(
            $this->released,
            $heard,
        );
        self::assertCount(
            1,
            $heard,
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
            [$first, $next],
            $this->released,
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
