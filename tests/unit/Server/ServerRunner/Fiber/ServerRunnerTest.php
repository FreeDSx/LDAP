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

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionAcceptor;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ProcessConnectionSlots;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ReloadRequester;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerRunner;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerSignals;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\EventLoopStoppableSleeper;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\BackgroundTasksInterface;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\SpawnedBackgroundTasks;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\Server\System\Resources\SpareMemory;
use FreeDSx\Socket\SocketServer;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ServerRunnerTest extends TestCase
{
    private RecordingLogger $logger;

    private SocketServerFactory&MockObject $sockets;

    private SpareMemory&MockObject $spareMemory;

    private EventLoop $loop;

    private EventLoopTaskSpawner $tasks;

    private ServerRunner $subject;

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->spareMemory = $this->createMock(SpareMemory::class);
        $this->spareMemory
            ->method('hasRoomForTask')
            ->willReturn(true);
        $this->tasks = new EventLoopTaskSpawner(
            $this->loop,
            spareMemory: $this->spareMemory,
        );
        $this->logger = new RecordingLogger();
        $this->sockets = $this->createMock(SocketServerFactory::class);
        $this->subject = $this->runnerWith(new SpawnedBackgroundTasks(
            periodicTasks: [new PeriodicTask(
                'hourly',
                3_600.0,
                static function (): void {},
            )],
            longLivedTasks: [],
            restartPolicy: new RestartPolicy(
                new ExponentialBackoff(
                    base: 0.5,
                    max: 30.0,
                ),
                60_000,
            ),
            spawner: $this->tasks,
            sleeper: new EventLoopStoppableSleeper($this->loop),
        ));
    }

    public function test_an_unexpected_accept_error_shuts_the_server_down_with_its_background_tasks(): void
    {
        $server = $this->createMock(SocketServer::class);
        $server
            ->method('accept')
            ->willThrowException(new RuntimeException('The listener broke.'));
        $server
            ->expects(self::once())
            ->method('close');
        $this->sockets
            ->method('makeAndBind')
            ->willReturn($server);

        $this->subject->run();

        self::assertSame(
            [
                ServerEvent::ServerStarted->value,
                ServerEvent::ServerAcceptFailed->value,
                ServerEvent::ShutdownDraining->value,
                ServerEvent::ShutdownStarted->value,
                ServerEvent::ShutdownCompleted->value,
            ],
            $this->logger->events(),
        );
        self::assertSame(
            'accept_failed',
            $this->logger->records[3]['context'][EventContext::REASON] ?? null,
        );
    }

    public function test_a_shutdown_may_use_the_memory_kept_for_running_tasks(): void
    {
        $server = $this->createMock(SocketServer::class);
        $server
            ->method('accept')
            ->willThrowException(new RuntimeException('The listener broke.'));
        $this->sockets
            ->method('makeAndBind')
            ->willReturn($server);

        $this->spareMemory
            ->expects(self::once())
            ->method('useReserve');

        $this->subject->run();
    }

    public function test_a_shutdown_stops_the_background_tasks_before_the_clients(): void
    {
        $stopped = new CallLog();
        $server = $this->createMock(SocketServer::class);
        $server
            ->method('accept')
            ->willThrowException(new RuntimeException('The listener broke.'));
        $server
            ->method('close')
            ->willReturnCallback(static function () use ($stopped, $server): SocketServer {
                $stopped->record('listener');

                return $server;
            });
        $this->sockets
            ->method('makeAndBind')
            ->willReturn($server);
        $backgroundTasks = $this->createMock(BackgroundTasksInterface::class);
        $backgroundTasks
            ->method('stop')
            ->willReturnCallback(static fn() => $stopped->record('background tasks'));

        $this->runnerWith($backgroundTasks)->run();

        self::assertSame(
            ['background tasks', 'listener'],
            $stopped->entries,
        );
    }

    public function test_a_failure_to_bind_leaves_the_runner(): void
    {
        $this->sockets
            ->method('makeAndBind')
            ->willThrowException(new RuntimeException('The port is taken.'));

        $this->expectExceptionObject(new RuntimeException('The port is taken.'));

        $this->subject->run();
    }

    private function runnerWith(BackgroundTasksInterface $backgroundTasks): ServerRunner
    {
        $configuration = $this->configuration();

        return new ServerRunner(
            $this->tasks,
            $configuration,
            $this->sockets,
            new ConnectionAcceptor(
                $configuration->served(),
                false,
                new ProcessConnectionSlots(),
                $this->tasks,
                new EventLoopStoppableSleeper($this->loop),
            ),
            $backgroundTasks,
            new ServerSignals(new PhpRuntime()),
            new ReloadRequester($this->tasks),
        );
    }

    private function configuration(): ServerConfiguration
    {
        $protocolFactory = $this->createMock(ServerProtocolFactoryInterface::class);

        return new ServerConfiguration(
            new RunnerConfiguration(
                TestServerOptions::defaults()->setLogger($this->logger),
                $protocolFactory,
                static fn(): ServerProtocolFactoryInterface => $protocolFactory,
            ),
            new ConnectionCeiling(),
            new NullMetricsRecorder(),
        );
    }
}
