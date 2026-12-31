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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner;

use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\MetricObservationInterface;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionAcceptor;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\ProcessConnectionSlots;
use FreeDSx\Ldap\Server\ServerRunner\ServedConfiguration;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\EventLoopStoppableSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\TaskSpawnerInterface;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Socket\Exception\AcceptException;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketAddress;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Server\ScriptedSocketServer;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\LimitedTaskSpawner;
use WeakReference;

final class ConnectionAcceptorTest extends TestCase
{
    /**
     * The longest a connection waits on its shutdown notice before it ends on its own.
     */
    private const CONNECTION_HOLD_SECONDS = 5.0;

    private EventLoop $loop;

    private RecordingLogger $logger;

    private MetricsRecorderInterface&MockObject $metrics;

    private ServerProtocolFactoryInterface&MockObject $protocolFactory;

    private ServerOptions $options;

    private ProcessConnectionSlots $connectionSlots;

    private ConnectionAcceptor $subject;

    /**
     * @var list<resource>
     */
    private array $peers = [];

    protected function setUp(): void
    {
        $this->loop = EventLoop::create();
        $this->logger = new RecordingLogger();
        $this->metrics = $this->createMock(MetricsRecorderInterface::class);
        $this->protocolFactory = $this->createMock(ServerProtocolFactoryInterface::class);
        $this->options = TestServerOptions::defaults();
        $this->connectionSlots = new ProcessConnectionSlots();
        $this->subject = $this->acceptorSpawningWith(new EventLoopTaskSpawner($this->loop));
    }

    protected function tearDown(): void
    {
        foreach ($this->peers as $peer) {
            fclose($peer);
        }
    }

    public function test_a_connection_accepted_as_shutdown_begins_is_rejected_and_closed(): void
    {
        $arriving = $this->connectedSocket();
        $server = new ScriptedSocketServer(
            [$arriving],
            onArrival: $this->subject->shutdown(...),
        );

        $this->protocolFactory
            ->expects(self::never())
            ->method('make');

        $this->accept($server);

        self::assertSame(
            ['shutting_down'],
            $this->rejectionReasons(),
        );
        self::assertFalse($arriving->isConnected());
    }

    public function test_a_connection_over_the_limit_is_rejected_and_closed(): void
    {
        $this->options->getNetworkConfig()->setMaxConnections(1);
        $this->connectionSlots->tryAcquire(1);
        $arriving = $this->connectedSocket();
        $server = new ScriptedSocketServer(
            [$arriving],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->protocolFactory
            ->expects(self::never())
            ->method('make');

        $this->accept($server);

        self::assertSame(
            ['connection_limit'],
            $this->rejectionReasons(),
        );
        self::assertFalse($arriving->isConnected());
    }

    public function test_a_connection_past_what_the_process_can_wait_on_is_rejected_whatever_the_server_allows(): void
    {
        $this->subject = $this->acceptorSpawningWith(
            new EventLoopTaskSpawner($this->loop),
            ceiling: new ConnectionCeiling(1),
        );
        $server = new ScriptedSocketServer(
            [$this->connectedSocket(), $this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilEnded(new CallLog()));

        $this->accept($server);

        self::assertSame(
            ['connection_limit'],
            $this->rejectionReasons(),
        );
    }

    public function test_a_client_is_served_and_logged_with_its_address(): void
    {
        $handler = $this->createMock(ServerProtocolHandler::class);
        $server = new ScriptedSocketServer(
            [$this->socketAt('192.0.2.7:50000')],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->protocolFactory
            ->expects(self::once())
            ->method('make')
            ->with(
                self::anything(),
                self::callback(static fn(ConnectionContext $context): bool => $context->remoteIp === '192.0.2.7'),
            )
            ->willReturn($handler);

        $this->accept($server);

        self::assertSame(
            '192.0.2.7',
            $this->contextOf(ServerEvent::ClientConnected)[EventContext::REMOTE_IP] ?? null,
        );
    }

    public function test_a_rejected_client_is_logged_with_its_address(): void
    {
        $this->options->getNetworkConfig()->setMaxConnections(1);
        $this->connectionSlots->tryAcquire(1);
        $server = new ScriptedSocketServer(
            [$this->socketAt('192.0.2.7:50000')],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertSame(
            '192.0.2.7',
            $this->contextOf(ServerEvent::ClientRejected)[EventContext::REMOTE_IP] ?? null,
        );
    }

    public function test_failed_accepts_are_logged_once_and_the_client_after_them_is_served(): void
    {
        $failure = new AcceptException('Unable to accept a waiting client: Too many open files');
        $server = new ScriptedSocketServer(
            [$failure, $failure, $this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->protocolFactory
            ->expects(self::once())
            ->method('make')
            ->willThrowException(new RuntimeException('The client reached the protocol handler.'));

        $this->accept($server);

        self::assertSame(
            [
                ServerEvent::ServerAcceptFailed->value,
                ServerEvent::ServerAcceptRecovered->value,
            ],
            $this->acceptEvents(),
        );
    }

    public function test_an_unexpected_accept_error_stops_accepting(): void
    {
        $server = new ScriptedSocketServer(
            [],
            onDrained: static fn() => throw new RuntimeException('The listener broke.'),
        );

        $this->accept($server);

        self::assertSame(
            [ServerEvent::ServerAcceptFailed->value],
            $this->acceptEvents(),
        );
    }

    public function test_a_client_slow_to_take_its_shutdown_notice_holds_up_no_other_notice(): void
    {
        $notified = new CallLog();
        $this->protocolFactory
            ->method('make')
            ->willReturnOnConsecutiveCalls(
                $this->connectionHeldUntilShutdown(
                    'stalled',
                    0.2,
                    $notified,
                ),
                $this->connectionHeldUntilShutdown(
                    'reading',
                    0.001,
                    $notified,
                ),
            );
        $server = new ScriptedSocketServer(
            [$this->connectedSocket(), $this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertSame(
            ['reading', 'stalled'],
            $notified->entries,
        );
    }

    public function test_the_drain_timer_runs_while_a_shutdown_notice_is_still_going_out(): void
    {
        $this->options->getNetworkConfig()->setShutdownTimeout(1);
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilShutdown(
                'stalled',
                1.5,
                new CallLog(),
            ));
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertContains(
            ServerEvent::ShutdownForced->value,
            $this->logger->events(),
        );
    }

    public function test_a_shutdown_timeout_of_zero_tells_each_session_and_then_closes_its_connection(): void
    {
        $this->options->getNetworkConfig()->setShutdownTimeout(0);
        $seen = new CallLog();
        $socket = $this->connectedSocket();
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilClosed(
                $socket,
                $seen,
            ));
        $server = new ScriptedSocketServer(
            [$socket],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertSame(
            ['told while open', 'closed'],
            $seen->entries,
        );
        self::assertContains(
            ServerEvent::ShutdownForced->value,
            $this->logger->events(),
        );
    }

    public function test_a_shutdown_past_its_timeout_aborts_a_session_that_waits_for_something_other_than_its_client(): void
    {
        $this->options->getNetworkConfig()->setShutdownTimeout(0);
        $ended = new CallLog();
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilAborted($ended));
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertSame(
            ['aborted'],
            $ended->entries,
        );
    }

    public function test_a_connection_whose_task_starts_after_a_shutdown_is_closed_without_a_session(): void
    {
        $socket = $this->connectedSocket();
        $server = new ScriptedSocketServer(
            [$socket],
            onDrained: $this->subject->shutdown(...),
        );

        $this->protocolFactory
            ->expects(self::never())
            ->method('make');

        $this->accept($server);

        self::assertFalse($socket->isConnected());
        self::assertNotContains(
            ServerEvent::ShutdownForced->value,
            $this->logger->events(),
        );
    }

    public function test_a_client_without_memory_for_its_task_is_rejected_and_gives_its_slot_back(): void
    {
        $observed = [];
        $this->metrics
            ->method('record')
            ->willReturnCallback(static function (MetricObservationInterface $observation) use (&$observed): void {
                $observed[] = $observation;
            });
        $this->options->getNetworkConfig()->setMaxConnections(1);
        $this->subject = $this->acceptorSpawningWith(new LimitedTaskSpawner(
            new EventLoopTaskSpawner($this->loop),
            0,
        ));
        $refused = [
            $this->connectedSocket(),
            $this->connectedSocket(),
        ];
        $server = new ScriptedSocketServer(
            $refused,
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->protocolFactory
            ->expects(self::never())
            ->method('make');

        $this->accept($server);

        self::assertSame(
            ['not_started', 'not_started'],
            $this->rejectionReasons(),
        );
        self::assertSame(
            [false, false],
            [$refused[0]->isConnected(), $refused[1]->isConnected()],
        );
        self::assertSame(
            [ConnectionObservation::Rejected, ConnectionObservation::Rejected],
            array_slice(
                $observed,
                1,
            ),
        );
        self::assertNotContains(
            ServerEvent::ShutdownForced->value,
            $this->logger->events(),
        );
    }

    public function test_a_client_without_memory_to_be_told_of_a_shutdown_is_closed_and_the_others_are_told(): void
    {
        $seen = new CallLog();
        $told = $this->connectedSocket();
        $closed = $this->connectedSocket();
        $this->subject = $this->acceptorSpawningWith(new LimitedTaskSpawner(
            new EventLoopTaskSpawner($this->loop),
            3,
        ));
        $this->protocolFactory
            ->method('make')
            ->willReturnOnConsecutiveCalls(
                $this->connectionHeldUntilShutdown(
                    'told',
                    0.001,
                    $seen,
                ),
                $this->connectionHeldUntilClosed(
                    $closed,
                    $seen,
                ),
            );
        $server = new ScriptedSocketServer(
            [$told, $closed],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertEqualsCanonicalizing(
            ['told', 'closed'],
            $seen->entries,
        );
        self::assertContains(
            ServerEvent::ClientNotifyFailed->value,
            $this->logger->events(),
        );
        self::assertNotContains(
            ServerEvent::ShutdownForced->value,
            $this->logger->events(),
        );
    }

    public function test_a_client_is_told_of_a_shutdown_once_there_is_memory_for_it_again(): void
    {
        $told = new CallLog();
        $this->subject = $this->acceptorSpawningWith(new LimitedTaskSpawner(
            new EventLoopTaskSpawner($this->loop),
            1,
            refusals: 1,
        ));
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilShutdown(
                'client',
                0.001,
                $told,
            ));
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertSame(
            ['client'],
            $told->entries,
        );
        self::assertNotContains(
            ServerEvent::ClientNotifyFailed->value,
            $this->logger->events(),
        );
    }

    public function test_a_client_that_leaves_while_another_waits_for_memory_to_be_told_is_not_told(): void
    {
        $told = new CallLog();
        $untilAnotherWaits = new EventLoopStoppableSleeper($this->loop);
        $sleeper = $this->createMock(StoppableSleeperInterface::class);
        $sleeper
            ->method('sleep')
            ->willReturnCallback(function () use ($untilAnotherWaits): void {
                $untilAnotherWaits->stop();
                $this->loop->sleep(0.001);
            });
        $this->subject = $this->acceptorSpawningWith(
            new LimitedTaskSpawner(
                new EventLoopTaskSpawner($this->loop),
                2,
                refusals: 1,
            ),
            $sleeper,
        );
        $leaving = $this->createMock(ServerProtocolHandler::class);
        $leaving
            ->method('handle')
            ->willReturnCallback(static function () use ($untilAnotherWaits): ?ConnectionObservation {
                $untilAnotherWaits->sleep(self::CONNECTION_HOLD_SECONDS);

                return null;
            });
        $leaving
            ->expects(self::never())
            ->method('shutdown');
        $this->protocolFactory
            ->method('make')
            ->willReturnOnConsecutiveCalls(
                $this->connectionHeldUntilShutdown(
                    'staying',
                    0.001,
                    $told,
                ),
                $leaving,
            );
        $server = new ScriptedSocketServer(
            [$this->connectedSocket(), $this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertSame(
            ['staying'],
            $told->entries,
        );
    }

    public function test_a_shutdown_without_memory_for_its_timer_still_closes_a_client_that_stays(): void
    {
        $this->options->getNetworkConfig()->setShutdownTimeout(0);
        $seen = new CallLog();
        $socket = $this->connectedSocket();
        $this->subject = $this->acceptorSpawningWith(new LimitedTaskSpawner(
            new EventLoopTaskSpawner($this->loop),
            2,
        ));
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilClosed(
                $socket,
                $seen,
            ));
        $server = new ScriptedSocketServer(
            [$socket],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertSame(
            ['told while open', 'closed'],
            $seen->entries,
        );
        self::assertContains(
            ServerEvent::ShutdownForced->value,
            $this->logger->events(),
        );
    }

    public function test_a_drain_ends_without_forcing_anything_once_the_last_connection_closes(): void
    {
        $this->options->getNetworkConfig()->setShutdownTimeout(60);
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilShutdown(
                'open',
                0.001,
                new CallLog(),
            ));
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );
        $started = microtime(true);

        $this->accept($server);

        self::assertNotContains(
            ServerEvent::ShutdownForced->value,
            $this->logger->events(),
        );
        self::assertLessThan(
            30.0,
            microtime(true) - $started,
        );
    }

    public function test_a_connection_accepted_after_a_reload_is_handled_under_the_reloaded_configuration(): void
    {
        $reloadedFactory = $this->createMock(ServerProtocolFactoryInterface::class);
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->protocolFactory
            ->expects(self::never())
            ->method('make');
        $reloadedFactory
            ->expects(self::once())
            ->method('make')
            ->willReturn($this->createMock(ServerProtocolHandler::class));

        $this->subject->useConfiguration($this->configurationOf($reloadedFactory));
        $this->accept($server);
    }

    #[DataProvider('reloadedSchemaProvider')]
    public function test_a_reload_ends_only_the_sessions_that_cannot_switch_to_another_schema(
        string $fingerprint,
        bool $canSwitch,
        string $firstEnd,
    ): void {
        $ended = new CallLog();
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilEnded(
                $ended,
                canSwitch: $canSwitch,
            ));
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: function () use ($fingerprint): void {
                $this->loop->sleep(0.0);
                $this->subject->useConfiguration($this->configurationServing($fingerprint));
                $this->subject->shutdown();
            },
        );

        $this->accept($server);

        self::assertSame(
            $firstEnd,
            $ended->entries[0] ?? null,
        );
    }

    /**
     * @return array<string, array{string, bool, string}>
     */
    public static function reloadedSchemaProvider(): array
    {
        return [
            'the same schema' => [
                '',
                false,
                'notice',
            ],
            'another schema the session switches to' => [
                'another',
                true,
                'notice',
            ],
            'another schema while the session waits on its client' => [
                'another',
                false,
                'unavailable',
            ],
        ];
    }

    public function test_an_open_session_does_not_keep_the_configuration_it_was_opened_under(): void
    {
        $configuration = $this->configurationOf($this->protocolFactory);
        $openedUnder = WeakReference::create($configuration);
        $this->subject->useConfiguration($configuration);
        unset($configuration);
        $isKept = true;
        $handler = $this->createMock(ServerProtocolHandler::class);
        $handler
            ->method('switchTo')
            ->willReturn(true);
        $handler
            ->method('handle')
            ->willReturnCallback(function () use ($openedUnder, &$isKept): ?ConnectionObservation {
                $this->subject->useConfiguration($this->configurationServing('another'));
                $isKept = $openedUnder->get() !== null;

                return null;
            });
        $this->protocolFactory
            ->method('make')
            ->willReturn($handler);
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertFalse($isKept);
    }

    public function test_a_session_made_while_the_schema_changes_switches_before_its_first_request(): void
    {
        $steps = new CallLog();
        $handler = $this->createMock(ServerProtocolHandler::class);
        $handler
            ->method('switchTo')
            ->willReturnCallback(static function (ServerProtocolFactoryInterface $factory) use ($steps): bool {
                $steps->record('switch to ' . $factory->schemaFingerprint());

                return true;
            });
        $handler
            ->method('handle')
            ->willReturnCallback(static function () use ($steps): ?ConnectionObservation {
                $steps->record('handle');

                return null;
            });
        $this->protocolFactory
            ->method('make')
            ->willReturnCallback(function () use ($handler): ServerProtocolHandler {
                $this->subject->useConfiguration($this->configurationServing('another'));

                return $handler;
            });
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertSame(
            [
                'switch to another',
                'handle',
            ],
            $steps->entries,
        );
    }

    public function test_retiring_ends_each_session_as_unavailable_without_a_shutdown_notice(): void
    {
        $ended = new CallLog();
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilEnded($ended));
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: $this->retireOnceServed(...),
        );

        $this->accept($server);

        self::assertSame(
            ['unavailable'],
            $ended->entries,
        );
    }

    public function test_retiring_stops_accepting_without_draining_for_a_shutdown(): void
    {
        $server = new ScriptedSocketServer(
            [],
            onDrained: $this->retireOnceServed(...),
        );

        $this->accept($server);

        self::assertTrue($this->subject->isRetired());
        self::assertNotContains(
            ServerEvent::ShutdownDraining->value,
            $this->logger->events(),
        );
    }

    public function test_a_retire_whose_sessions_outlast_the_shutdown_timeout_records_no_forced_shutdown(): void
    {
        $this->options->getNetworkConfig()->setShutdownTimeout(1);
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilEnded(
                new CallLog(),
                1.5,
            ));
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: $this->retireOnceServed(...),
        );

        $this->accept($server);

        self::assertNotContains(
            ServerEvent::ShutdownForced->value,
            $this->logger->events(),
        );
    }

    public function test_a_shutdown_after_retiring_sends_no_shutdown_notice(): void
    {
        $ended = new CallLog();
        $this->protocolFactory
            ->method('make')
            ->willReturn($this->connectionHeldUntilEnded($ended));
        $server = new ScriptedSocketServer(
            [$this->connectedSocket()],
            onDrained: function (): void {
                $this->retireOnceServed();
                $this->subject->shutdown();
            },
        );

        $this->accept($server);

        self::assertSame(
            ['unavailable'],
            $ended->entries,
        );
    }

    public function test_an_acceptor_shut_down_is_not_retired(): void
    {
        $server = new ScriptedSocketServer(
            [],
            onDrained: $this->shutDownOnceServed(...),
        );

        $this->accept($server);

        self::assertFalse($this->subject->isRetired());
    }

    private function accept(ScriptedSocketServer $server): void
    {
        $this->loop->run(fn() => $this->subject->accept($server));
    }

    private function shutDownOnceServed(): void
    {
        // The task of an accepted client starts only once the acceptor waits.
        $this->loop->sleep(0.0);
        $this->subject->shutdown();
    }

    private function retireOnceServed(): void
    {
        $this->loop->sleep(0.0);
        $this->subject->retire();
    }

    private function acceptorSpawningWith(
        TaskSpawnerInterface $spawner,
        ?StoppableSleeperInterface $sleeper = null,
        ConnectionCeiling $ceiling = new ConnectionCeiling(),
    ): ConnectionAcceptor {
        return new ConnectionAcceptor(
            $this->configurationOf(
                $this->protocolFactory,
                $ceiling,
            ),
            false,
            $this->connectionSlots,
            $spawner,
            $sleeper ?? new EventLoopStoppableSleeper($this->loop),
            $this->metrics,
        );
    }

    private function configurationServing(string $fingerprint): ServedConfiguration
    {
        $factory = $this->createStub(ServerProtocolFactoryInterface::class);
        $factory
            ->method('schemaFingerprint')
            ->willReturn($fingerprint);

        return $this->configurationOf($factory);
    }

    private function configurationOf(
        ServerProtocolFactoryInterface $factory,
        ConnectionCeiling $ceiling = new ConnectionCeiling(),
    ): ServedConfiguration {
        return new ServedConfiguration(
            $this->options,
            $factory,
            new EventLogger(
                $this->logger,
                EventLogPolicy::default(),
            ),
            $ceiling,
        );
    }

    /**
     * A connection whose session ends only once its socket is closed, recording when it was told of a shutdown.
     */
    private function connectionHeldUntilClosed(
        Socket $socket,
        CallLog $seen,
    ): ServerProtocolHandler {
        $handler = $this->createMock(ServerProtocolHandler::class);
        $handler
            ->method('handle')
            ->willReturnCallback(function () use ($socket, $seen): ?ConnectionObservation {
                $deadline = microtime(true) + self::CONNECTION_HOLD_SECONDS;
                while ($socket->isConnected() && microtime(true) < $deadline) {
                    $this->loop->sleep(0.01);
                }
                $seen->record($socket->isConnected() ? 'left open' : 'closed');

                return null;
            });
        $handler
            ->method('shutdown')
            ->willReturnCallback(static function () use ($socket, $seen): void {
                $seen->record($socket->isConnected() ? 'told while open' : 'told once closed');
            });

        return $handler;
    }

    /**
     * A connection whose session ends only once it is aborted, whatever happens to its socket.
     */
    private function connectionHeldUntilAborted(CallLog $ended): ServerProtocolHandler
    {
        $handler = $this->createMock(ServerProtocolHandler::class);
        $handler
            ->method('handle')
            ->willReturnCallback(function () use ($ended): ?ConnectionObservation {
                $deadline = microtime(true) + self::CONNECTION_HOLD_SECONDS;
                while ($ended->entries === [] && microtime(true) < $deadline) {
                    $this->loop->sleep(0.01);
                }

                return null;
            });
        $handler
            ->method('abort')
            ->willReturnCallback(static function () use ($ended): void {
                $ended->record('aborted');
            });

        return $handler;
    }

    /**
     * A connection held open until its session is ended, recording whether it was told of a shutdown or ended unavailable.
     */
    private function connectionHeldUntilEnded(
        CallLog $ended,
        float $endSeconds = 0.0,
        bool $canSwitch = false,
    ): ServerProtocolHandler {
        $handler = $this->createMock(ServerProtocolHandler::class);
        $handler
            ->method('switchTo')
            ->willReturn($canSwitch);
        $handler
            ->method('handle')
            ->willReturnCallback(function () use ($ended): ?ConnectionObservation {
                $deadline = microtime(true) + self::CONNECTION_HOLD_SECONDS;
                while ($ended->entries === [] && microtime(true) < $deadline) {
                    $this->loop->sleep(0.01);
                }

                return null;
            });
        $handler
            ->method('shutdown')
            ->willReturnCallback(static function () use ($ended): void {
                $ended->record('notice');
            });
        $handler
            ->method('endAsUnavailable')
            ->willReturnCallback(function () use ($ended, $endSeconds): void {
                if ($endSeconds > 0) {
                    $this->loop->sleep($endSeconds);
                }
                $ended->record('unavailable');
            });

        return $handler;
    }

    /**
     * A connection held open until its shutdown notice goes out after the given seconds.
     */
    private function connectionHeldUntilShutdown(
        string $name,
        float $noticeSeconds,
        CallLog $notified,
    ): ServerProtocolHandler {
        $handler = $this->createMock(ServerProtocolHandler::class);
        $handler
            ->method('handle')
            ->willReturnCallback(function () use ($name, $notified): ?ConnectionObservation {
                $deadline = microtime(true) + self::CONNECTION_HOLD_SECONDS;
                while (!in_array($name, $notified->entries, true) && microtime(true) < $deadline) {
                    $this->loop->sleep(0.01);
                }

                return null;
            });
        $handler
            ->method('shutdown')
            ->willReturnCallback(function () use ($name, $noticeSeconds, $notified): void {
                $this->loop->sleep($noticeSeconds);
                $notified->record($name);
            });

        return $handler;
    }

    private function connectedSocket(): Socket
    {
        $pair = stream_socket_pair(
            PHP_OS_FAMILY === 'Windows' ? STREAM_PF_INET : STREAM_PF_UNIX,
            STREAM_SOCK_STREAM,
            STREAM_IPPROTO_IP,
        );
        self::assertIsArray($pair);
        $this->peers[] = $pair[1];

        return new Socket($pair[0]);
    }

    /**
     * A client socket whose peer is at the given address.
     */
    private function socketAt(string $address): Socket
    {
        $socket = $this->createMock(Socket::class);
        $socket->method('getPeerAddress')->willReturn(SocketAddress::tryFromName($address));

        return $socket;
    }

    /**
     * @return array<string, mixed>
     */
    private function contextOf(ServerEvent $event): array
    {
        foreach ($this->logger->records as $record) {
            if (($record['context'][EventContext::EVENT] ?? null) === $event->value) {
                return $record['context'];
            }
        }

        self::fail(sprintf(
            'No %s event was logged.',
            $event->value,
        ));
    }

    /**
     * @return list<mixed>
     */
    private function acceptEvents(): array
    {
        $accepts = [
            ServerEvent::ServerAcceptFailed->value,
            ServerEvent::ServerAcceptRecovered->value,
        ];

        return array_values(array_filter(
            $this->logger->events(),
            static fn(mixed $event): bool => in_array(
                $event,
                $accepts,
                true,
            ),
        ));
    }

    /**
     * @return list<mixed>
     */
    private function rejectionReasons(): array
    {
        $reasons = [];

        foreach ($this->logger->records as $record) {
            if (($record['context'][EventContext::EVENT] ?? null) !== ServerEvent::ClientRejected->value) {
                continue;
            }
            $reasons[] = $record['context'][EventContext::REASON] ?? null;
        }

        return $reasons;
    }
}
