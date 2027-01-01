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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer;

use Closure;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\OutsideSharedConfigurationException;
use FreeDSx\Ldap\Exception\ServerOwnedContextException;
use FreeDSx\Ldap\Exception\UnresolvedReplicaMovesException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\CrossContextMoveException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutsideNamingContextException;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BackoffSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\Config\ReconnectBackoff;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\NoMetricsFlush;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\System\Files\AtomicFile;
use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Server\System\Process\Signals\ShutdownSignalsInterface;
use FreeDSx\Ldap\Sync\Consumer\ChangeApplierInterface;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\FileReplicationCheckpoint;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\InMemoryReplicationCheckpoint;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\ReplicationCheckpointInterface;
use FreeDSx\Ldap\Sync\Consumer\LdapReplica;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use FreeDSx\Ldap\Sync\Consumer\ReplicaConsumer;
use FreeDSx\Ldap\Sync\Consumer\ReplicaStatusTracker;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use FreeDSx\Ldap\Sync\Result\SyncIdSetResult;
use FreeDSx\Ldap\Sync\Session;
use FreeDSx\Ldap\Sync\SyncRepl;
use FreeDSx\Socket\Exception\IdleTimeoutException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Throwable;

use function count;
use function sys_get_temp_dir;
use function uniqid;

final class LdapReplicaTest extends TestCase
{
    private ChangeApplierInterface&MockObject $applier;

    private ReplicationCheckpointInterface $checkpoint;

    private StoppableSleeperInterface&MockObject $sleeper;

    private ShutdownSignalsInterface&MockObject $signals;

    private SyncRepl&MockObject $syncRepl;

    private PrimaryConnectionFactory&MockObject $connectionFactory;

    private LdapClient&MockObject $client;

    private LdapReplica $subject;

    private Closure $shutdown;

    private Closure $refreshDoneHandler;

    private Closure $refreshRequiredHandler;

    private Closure $cookieHandler;

    private Closure $idSetHandler;

    private ?string $usedCookie = null;

    private StoredMetricsRecorder $recorder;

    private FrozenClock $clock;

    private ?ReplicaState $stateAtConnect = null;

    private RecordingLogger $eventLog;

    protected function setUp(): void
    {
        $this->eventLog = new RecordingLogger();
        $this->recorder = new StoredMetricsRecorder();
        $this->clock = FrozenClock::fromString('@1700000000');

        $noop = static function (): void {};
        $this->shutdown = $noop;
        $this->refreshDoneHandler = $noop;
        $this->refreshRequiredHandler = $noop;
        $this->cookieHandler = $noop;
        $this->idSetHandler = $noop;

        $this->applier = $this->createMock(ChangeApplierInterface::class);
        $this->checkpoint = new InMemoryReplicationCheckpoint();
        $this->sleeper = $this->createMock(StoppableSleeperInterface::class);
        $this->signals = $this->createMock(ShutdownSignalsInterface::class);
        $this->signals->method('onShutdown')
            ->willReturnCallback(function (callable $handler): void {
                $this->shutdown = Closure::fromCallable($handler);
            });

        $this->syncRepl = $this->createMock(SyncRepl::class);
        $this->syncRepl->method('useCookie')
            ->willReturnCallback(function (?string $cookie): SyncRepl {
                $this->usedCookie = $cookie;

                return $this->syncRepl;
            });
        $this->syncRepl->method('useCookieHandler')
            ->willReturnCallback(function (Closure $handler): SyncRepl {
                $this->cookieHandler = $handler;

                return $this->syncRepl;
            });
        $this->syncRepl->method('useIdSetHandler')
            ->willReturnCallback(function (Closure $handler): SyncRepl {
                $this->idSetHandler = $handler;

                return $this->syncRepl;
            });
        $this->syncRepl->method('useRefreshDoneHandler')
            ->willReturnCallback(function (Closure $handler): SyncRepl {
                $this->refreshDoneHandler = $handler;

                return $this->syncRepl;
            });
        $this->syncRepl->method('useRefreshRequiredHandler')
            ->willReturnCallback(function (Closure $handler): SyncRepl {
                $this->refreshRequiredHandler = $handler;

                return $this->syncRepl;
            });

        $this->client = $this->createMock(LdapClient::class);
        $this->connectionFactory = $this->createMock(PrimaryConnectionFactory::class);
        $this->connectionFactory->method('makeClient')
            ->willReturn($this->client);
        $this->connectionFactory->method('connectSyncRepl')
            ->willReturnCallback(function (): SyncRepl {
                $this->stateAtConnect = $this->replicaMetrics()?->state;

                return $this->syncRepl;
            });

        $this->subject = $this->replica();
    }

    public function test_a_refresh_the_primary_requires_again_is_checkpointed_once_it_is_reconciled(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $checkpointsAtReconcile = [];

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-1');
                ($this->refreshRequiredHandler)(null);
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-2');
                ($this->shutdown)();
            });
        $this->applier->expects(self::exactly(2))
            ->method('beginRefresh');
        $this->applier->method('reconcile')
            ->willReturnCallback(function () use (&$checkpointsAtReconcile): void {
                $checkpointsAtReconcile[] = $this->checkpoint->read();
            });

        $this->subject->run();

        self::assertSame(
            [null, 'cookie-1'],
            $checkpointsAtReconcile,
        );
        self::assertSame(
            'cookie-2',
            $this->checkpoint->read(),
        );
    }

    public function test_a_failed_reconcile_of_a_required_refresh_keeps_the_previous_checkpoint(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $reconciles = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-1');
                ($this->refreshRequiredHandler)(null);
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-2');
            });
        $this->applier->method('reconcile')
            ->willReturnCallback(function () use (&$reconciles): void {
                if (++$reconciles === 2) {
                    throw new RuntimeException('reconcile failed');
                }
            });
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });

        $this->subject->run();

        self::assertSame(
            'cookie-1',
            $this->checkpoint->read(),
        );
    }

    public function test_held_back_moves_are_settled_before_a_persist_checkpoint(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $checkpointsAtSettle = [];

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-refresh');
                ($this->cookieHandler)('cookie-persist');
                ($this->shutdown)();
            });
        $this->applier->method('settle')
            ->willReturnCallback(function () use (&$checkpointsAtSettle): void {
                $checkpointsAtSettle[] = $this->checkpoint->read();
            });

        $this->subject->run();

        self::assertSame(
            [null, 'cookie-refresh'],
            $checkpointsAtSettle,
        );
    }

    public function test_a_change_applied_after_a_refresh_without_a_cookie_is_settled_before_its_checkpoint(): void
    {
        $entry = $this->createMock(SyncEntryResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $settles = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function (Closure $entryHandler) use ($entry, $session): void {
                ($this->refreshDoneHandler)($session);
                $entryHandler(
                    $entry,
                    $session,
                );
                ($this->cookieHandler)('cookie-persist');
                ($this->shutdown)();
            });
        $this->applier->method('settle')
            ->willReturnCallback(function () use (&$settles): void {
                ++$settles;
            });

        $this->subject->run();

        self::assertSame(
            2,
            $settles,
        );
    }

    public function test_an_id_set_applied_after_a_refresh_without_a_cookie_is_settled_before_its_checkpoint(): void
    {
        $idSet = $this->createMock(SyncIdSetResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $settles = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($idSet, $session): void {
                ($this->refreshDoneHandler)($session);
                ($this->idSetHandler)(
                    $idSet,
                    $session,
                );
                ($this->cookieHandler)('cookie-persist');
                ($this->shutdown)();
            });
        $this->applier->method('settle')
            ->willReturnCallback(function () use (&$settles): void {
                ++$settles;
            });

        $this->subject->run();

        self::assertSame(
            2,
            $settles,
        );
    }

    public function test_held_back_moves_are_settled_after_reconciling_and_before_the_refresh_checkpoint(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $calls = [];

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-after');
                ($this->shutdown)();
            });
        $this->applier->method('reconcile')
            ->willReturnCallback(function () use (&$calls): void {
                $calls[] = 'reconcile';
            });
        $this->applier->method('settle')
            ->willReturnCallback(function () use (&$calls): void {
                $calls[] = 'settle:' . ($this->checkpoint->read() ?? 'none');
            });

        $this->subject->run();

        self::assertSame(
            ['reconcile', 'settle:none'],
            $calls,
        );
    }

    public function test_links_held_back_by_a_refresh_are_completed_after_reconciling_and_before_the_refresh_checkpoint(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $calls = [];

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-after');
                ($this->shutdown)();
            });
        $this->applier->method('reconcile')
            ->willReturnCallback(function () use (&$calls): void {
                $calls[] = 'reconcile';
            });
        $this->applier->method('completeRefresh')
            ->willReturnCallback(function () use (&$calls): void {
                $calls[] = 'complete:' . ($this->checkpoint->read() ?? 'none');
            });

        $this->subject->run();

        self::assertSame(
            ['reconcile', 'complete:none'],
            $calls,
        );
    }

    public function test_an_incremental_refresh_completes_the_links_it_held_back(): void
    {
        $session = (new Session(
            Session::MODE_LISTEN,
            'from-primary',
        ))->markRefreshComplete(true);

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->shutdown)();
            });

        $this->applier->expects(self::once())
            ->method('completeRefresh');

        $this->subject->run();
    }

    public function test_a_refresh_whose_held_back_links_cannot_be_completed_keeps_the_previous_checkpoint(): void
    {
        $this->checkpoint->write('resume-me');
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-after');
                ($this->shutdown)();
            });
        $this->applier->method('completeRefresh')
            ->willThrowException(new RuntimeException('linking failed'));
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });

        $this->subject->run();

        self::assertSame(
            'resume-me',
            $this->checkpoint->read(),
        );
    }

    public function test_moves_left_unplaced_in_a_window_reload_the_content_on_the_next_sync(): void
    {
        $this->checkpoint->write('resume-me');
        $session = (new Session(
            Session::MODE_LISTEN,
            'from-primary',
        ))->markRefreshComplete(true);
        $syncs = 0;
        $settles = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session, &$syncs): void {
                if (++$syncs > 1) {
                    ($this->shutdown)();

                    return;
                }
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-refresh');
                ($this->cookieHandler)('cookie-persist');
            });
        $this->applier->method('settle')
            ->willReturnCallback(function () use (&$settles): void {
                if (++$settles === 2) {
                    throw new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']);
                }
            });

        $this->subject->run();

        self::assertNull($this->usedCookie);
        self::assertNull($this->checkpoint->read());
    }

    public function test_moves_left_unplaced_by_a_full_refresh_are_logged_and_the_checkpoint_is_written(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $subject = $this->replica($logger);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-after');
                ($this->shutdown)();
            });
        $this->applier->method('settle')
            ->willThrowException(new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']));
        $logger->expects(self::once())
            ->method('error');

        $subject->run();

        self::assertSame(
            'cookie-after',
            $this->checkpoint->read(),
        );
    }

    public function test_an_entry_that_cannot_be_placed_during_a_full_refresh_is_logged_and_the_refresh_goes_on(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $subject = $this->replica($logger);
        $entry = $this->createMock(SyncEntryResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function (Closure $entryHandler) use ($entry, $session, &$syncs): void {
                if (++$syncs > 1) {
                    ($this->shutdown)();

                    return;
                }
                $entryHandler($entry, $session);
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-after');
                ($this->shutdown)();
            });
        $this->applier->method('apply')
            ->willThrowException(new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']));
        $this->applier->expects(self::once())
            ->method('reconcile');
        $logger->expects(self::once())
            ->method('error');

        $subject->run();

        self::assertSame(
            'cookie-after',
            $this->checkpoint->read(),
        );
    }

    public function test_an_entry_that_cannot_be_placed_once_a_full_refresh_completes_reloads_the_content(): void
    {
        $entry = $this->createMock(SyncEntryResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function (Closure $entryHandler) use ($entry, $session, &$syncs): void {
                if (++$syncs > 1) {
                    ($this->shutdown)();

                    return;
                }
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-after');
                $entryHandler($entry, $session);
            });
        $this->applier->method('apply')
            ->willThrowException(new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']));

        $this->subject->run();

        self::assertNull($this->usedCookie);
    }

    public function test_an_entry_that_cannot_be_placed_after_a_cookie_reloads_the_content(): void
    {
        $this->checkpoint->write('resume-me');
        $entry = $this->createMock(SyncEntryResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function (Closure $entryHandler) use ($entry, $session, &$syncs): void {
                if (++$syncs > 1) {
                    ($this->shutdown)();

                    return;
                }
                $entryHandler($entry, $session);
            });
        $this->applier->method('apply')
            ->willThrowException(new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']));
        $this->sleeper->expects(self::never())
            ->method('sleep');

        $this->subject->run();

        self::assertNull($this->usedCookie);
        self::assertNull($this->checkpoint->read());
    }

    public function test_entries_a_full_refresh_cannot_move_back_are_logged_and_the_checkpoint_is_written(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $subject = $this->replica($logger);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session, &$syncs): void {
                if (++$syncs > 1) {
                    ($this->shutdown)();

                    return;
                }
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-after');
                ($this->shutdown)();
            });
        $this->applier->method('reconcile')
            ->willThrowException(new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']));
        $this->applier->expects(self::once())
            ->method('settle');
        $logger->expects(self::once())
            ->method('error');

        $subject->run();

        self::assertSame(
            'cookie-after',
            $this->checkpoint->read(),
        );
    }

    public function test_entries_a_refresh_after_a_cookie_cannot_move_back_reload_the_content(): void
    {
        $this->checkpoint->write('resume-me');
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session, &$syncs): void {
                if (++$syncs > 1) {
                    ($this->shutdown)();

                    return;
                }
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-after');
            });
        $this->applier->method('reconcile')
            ->willThrowException(new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']));

        $this->subject->run();

        self::assertNull($this->usedCookie);
        self::assertNull($this->checkpoint->read());
    }

    public function test_a_restart_part_way_through_a_reload_starts_over_with_a_full_refresh(): void
    {
        $this->checkpoint->write('resume-me');
        $entry = $this->createMock(SyncEntryResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function (Closure $entryHandler) use ($entry, $session, &$syncs): void {
                if (++$syncs === 1) {
                    $entryHandler($entry, $session);

                    return;
                }
                ($this->shutdown)();
            });
        $this->applier->method('apply')
            ->willThrowException(new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']));

        $this->subject->run();
        $this->replica()->run();

        self::assertSame(
            3,
            $syncs,
        );
        self::assertNull($this->usedCookie);
    }

    public function test_a_present_phase_refresh_applies_reconciles_and_checkpoints(): void
    {
        $entry = $this->createMock(SyncEntryResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );

        $this->syncRepl->method('listen')
            ->willReturnCallback(function (Closure $entryHandler) use ($entry, $session): void {
                $entryHandler($entry, $session);
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-after');
                ($this->shutdown)();
            });

        $checkpointDuringReconcile = 'unset';

        $this->applier->expects(self::once())
            ->method('beginRefresh');
        $this->applier->expects(self::once())
            ->method('apply')
            ->with(
                $entry,
                $session,
            );
        $this->applier->expects(self::once())
            ->method('reconcile')
            ->willReturnCallback(function () use (&$checkpointDuringReconcile): void {
                $checkpointDuringReconcile = $this->checkpoint->read();
            });

        $this->subject->run();

        self::assertNull(
            $checkpointDuringReconcile,
            'A checkpoint written before the by-absence deletes would resume past them after a crash.',
        );
        self::assertSame(
            'cookie-after',
            $this->checkpoint->read(),
        );
    }

    public function test_a_persist_phase_cookie_is_checkpointed_without_waiting(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('cookie-refresh');
                ($this->cookieHandler)('cookie-persist');
                ($this->shutdown)();
            });

        $this->subject->run();

        self::assertSame(
            'cookie-persist',
            $this->checkpoint->read(),
        );
    }

    public function test_a_received_id_set_is_routed_to_the_applier(): void
    {
        $idSet = $this->createMock(SyncIdSetResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($idSet, $session): void {
                ($this->idSetHandler)($idSet, $session);
                ($this->shutdown)();
            });

        $this->applier->expects(self::once())
            ->method('applyIdSet')
            ->with(
                $idSet,
                $session,
            );

        $this->subject->run();
    }

    public function test_an_incremental_refresh_applies_without_reconciling(): void
    {
        $entry = $this->createMock(SyncEntryResult::class);
        $session = (new Session(
            Session::MODE_LISTEN,
            'from-primary',
        ))->markRefreshComplete(true);

        $this->syncRepl->method('listen')
            ->willReturnCallback(function (Closure $entryHandler) use ($entry, $session): void {
                $entryHandler($entry, $session);
                ($this->refreshDoneHandler)($session);
                ($this->shutdown)();
            });

        $this->applier->expects(self::once())
            ->method('apply');
        $this->applier->expects(self::never())
            ->method('reconcile');

        $this->subject->run();
    }

    public function test_a_refresh_with_a_present_phase_followed_by_a_delete_phase_reconciles(): void
    {
        $session = (new Session(
            Session::MODE_LISTEN,
            'from-primary',
        ))->markPresentPhase()
            ->markRefreshComplete(true);

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->shutdown)();
            });

        $this->applier->expects(self::once())
            ->method('reconcile');

        $this->subject->run();
    }

    public function test_it_resumes_from_the_stored_checkpoint_cookie(): void
    {
        $this->checkpoint->write('resume-me');
        $this->syncRepl->method('listen')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });

        $this->subject->run();

        self::assertSame(
            'resume-me',
            $this->usedCookie,
        );
    }

    public function test_it_backs_off_before_reconnecting_after_a_failure(): void
    {
        $this->syncRepl->method('listen')
            ->willReturnCallback(function (): void {
                throw new RuntimeException('connection lost');
            });
        $this->sleeper->expects(self::once())
            ->method('sleep')
            ->with(1.0)
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });

        $this->subject->run();
    }

    public function test_a_sync_broken_off_by_a_shutdown_stops_without_waiting(): void
    {
        $this->syncRepl->method('listen')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();

                throw new RuntimeException('connection closed');
            });
        $this->sleeper->expects(self::never())
            ->method('sleep');

        $this->subject->run();
    }

    public function test_stopping_wakes_a_backoff_wait_in_progress(): void
    {
        $this->sleeper->expects(self::once())
            ->method('stop');

        $this->subject->stop();
    }

    public function test_a_sync_that_completed_its_refresh_before_failing_reconnects_after_the_initial_delay(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;
        $delays = [];

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session, &$syncs): void {
                if (++$syncs === 3) {
                    ($this->refreshDoneHandler)($session);
                }

                throw new RuntimeException('connection lost');
            });
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (float $seconds) use (&$delays): void {
                $delays[] = $seconds;
                if (count($delays) === 3) {
                    ($this->shutdown)();
                }
            });

        $this->subject->run();

        self::assertSame(
            [1.0, 2.0, 1.0],
            $delays,
        );
    }

    public function test_a_refresh_checkpointed_before_a_failure_reconnects_after_the_initial_delay(): void
    {
        $session = (new Session(
            Session::MODE_LISTEN,
            'from-primary',
        ))->markRefreshComplete(refreshCookie: true);
        $syncs = 0;
        $delays = [];

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session, &$syncs): void {
                if (++$syncs === 3) {
                    ($this->refreshDoneHandler)($session);
                    ($this->cookieHandler)('refreshed');
                }

                throw new RuntimeException('connection lost');
            });
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (float $seconds) use (&$delays): void {
                $delays[] = $seconds;
                if (count($delays) === 3) {
                    ($this->shutdown)();
                }
            });

        $this->subject->run();

        self::assertSame(
            [1.0, 2.0, 1.0],
            $delays,
        );
    }

    public function test_a_refresh_whose_new_cookie_cannot_be_checkpointed_keeps_growing_the_backoff(): void
    {
        $this->checkpoint = new FileReplicationCheckpoint(AtomicFile::fromPath(
            sys_get_temp_dir() . '/freedsx-missing-' . uniqid() . '/cookie',
        ));
        $this->subject = $this->replica();
        $session = (new Session(
            Session::MODE_LISTEN,
            null,
        ))->markRefreshComplete(refreshCookie: true);
        $delays = [];

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->cookieHandler)('refreshed');
            });
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (float $seconds) use (&$delays): void {
                $delays[] = $seconds;
                if (count($delays) === 3) {
                    ($this->shutdown)();
                }
            });

        $this->subject->run();

        $failure = $this->failureContexts()[2] ?? [];
        self::assertSame(
            [
                [1.0, 2.0, 4.0],
                'refreshing',
                3,
                FileException::class,
            ],
            [
                $delays,
                $failure[EventContext::STATE] ?? null,
                $failure[EventContext::CONSECUTIVE_FAILURES] ?? null,
                $failure[EventContext::EXCEPTION_CLASS] ?? null,
            ],
        );
    }

    public function test_a_sync_that_ends_before_completing_its_refresh_keeps_the_backoff(): void
    {
        $syncs = 0;
        $delays = [];

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use (&$syncs): void {
                if (++$syncs !== 2) {
                    throw new RuntimeException('connection lost');
                }
            });
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (float $seconds) use (&$delays): void {
                $delays[] = $seconds;
                if (count($delays) === 2) {
                    ($this->shutdown)();
                }
            });

        $this->subject->run();

        self::assertSame(
            [1.0, 2.0],
            $delays,
        );
    }

    public function test_a_sync_reports_each_state_it_passes_through(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $states = [];

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session, &$states): void {
                $states[] = $this->replicaMetrics()?->state;
                ($this->refreshDoneHandler)($session);
                $states[] = $this->replicaMetrics()?->state;
                ($this->refreshRequiredHandler)(null);
                $states[] = $this->replicaMetrics()?->state;
                ($this->shutdown)();
            });

        $this->subject->run();
        $states[] = $this->replicaMetrics()?->state;

        self::assertSame(
            ReplicaState::Connecting,
            $this->stateAtConnect,
        );
        self::assertSame(
            [
                ReplicaState::Refreshing,
                ReplicaState::Persisting,
                ReplicaState::Refreshing,
                ReplicaState::Stopped,
            ],
            $states,
        );
    }

    public function test_a_failed_sync_reports_it_is_retrying_and_counts_the_failure(): void
    {
        $retries = [];

        $this->syncRepl->method('listen')
            ->willThrowException(new RuntimeException('connection lost'));
        $this->sleeper->method('sleep')
            ->willReturnCallback(function () use (&$retries): void {
                $retries[] = $this->replicaMetrics();
                if (count($retries) === 2) {
                    ($this->shutdown)();
                }
            });

        $this->subject->run();

        self::assertEquals(
            [
                new ReplicaMetrics(
                    ReplicaState::Retrying,
                    0,
                    1_700_000_000,
                    1,
                ),
                new ReplicaMetrics(
                    ReplicaState::Retrying,
                    0,
                    1_700_000_000,
                    2,
                ),
            ],
            $retries,
        );
    }

    public function test_a_completed_refresh_puts_earlier_failures_behind_it(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session, &$syncs): void {
                if (++$syncs === 1) {
                    throw new RuntimeException('connection lost');
                }
                ($this->refreshDoneHandler)($session);
                ($this->shutdown)();
            });
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (): void {
                $this->clock->setTo($this->clock->now()->modify('+1 second'));
            });

        $this->subject->run();

        self::assertEquals(
            new ReplicaMetrics(
                ReplicaState::Stopped,
                1_700_000_001,
                1_700_000_000,
                0,
            ),
            $this->replicaMetrics(),
        );
    }

    public function test_a_checkpoint_saved_past_the_refresh_marks_progress(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                $this->clock->setTo($this->clock->now()->modify('+30 seconds'));
                ($this->cookieHandler)('cookie-persist');
                ($this->shutdown)();
            });

        $this->subject->run();

        self::assertSame(
            1_700_000_030,
            $this->replicaMetrics()?->lastSuccessAt,
        );
    }

    public function test_entries_that_cannot_be_placed_count_as_a_failure(): void
    {
        $entry = $this->createMock(SyncEntryResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;
        $failures = null;

        $this->checkpoint->write('resume-me');
        $this->syncRepl->method('listen')
            ->willReturnCallback(function (Closure $entryHandler) use ($entry, $session, &$syncs, &$failures): void {
                if (++$syncs === 1) {
                    $entryHandler(
                        $entry,
                        $session,
                    );
                }
                $failures = $this->replicaMetrics()?->consecutiveFailures;
                ($this->shutdown)();
            });
        $this->applier->method('apply')
            ->willThrowException(new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']));

        $this->subject->run();

        self::assertSame(
            1,
            $failures,
        );
    }

    public function test_a_sync_broken_off_by_a_shutdown_is_not_counted_as_a_failure(): void
    {
        $this->syncRepl->method('listen')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();

                throw new RuntimeException('connection closed');
            });

        $this->subject->run();

        self::assertSame(
            0,
            $this->replicaMetrics()?->consecutiveFailures,
        );
    }

    #[DataProvider('haltProvider')]
    public function test_an_entry_the_replica_cannot_hold_halts_the_sync_until_shutdown(
        Throwable $refusal,
        string $reason,
        string $dn,
    ): void {
        $this->subject = $this->replica(backoff: new ReconnectBackoff(
            0.0,
            0.0,
        ));
        $listens = 0;
        $pauses = [];
        $stateWhileHalted = null;
        $this->syncRepl->method('listen')
            ->willReturnCallback(static function () use (&$listens, $refusal): void {
                $listens++;

                throw $refusal;
            });
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (float $seconds) use (&$pauses, &$stateWhileHalted): void {
                $pauses[] = $seconds;
                $stateWhileHalted = $this->replicaMetrics()?->state;
                if (count($pauses) === 2) {
                    ($this->shutdown)();
                }
            });
        $this->applier->expects(self::once())
            ->method('linkHeldValues');

        $this->subject->run();

        self::assertSame(
            [
                1,
                [
                    1.0,
                    1.0,
                ],
                ReplicaState::Stopped,
                [ServerEvent::ReplicaSyncHalted->value],
                [$dn],
                [$reason],
                [ReplicaState::Refreshing->value],
            ],
            [
                $listens,
                $pauses,
                $stateWhileHalted,
                $this->eventLog->events(),
                $this->eventLog->valuesOf(
                    ServerEvent::ReplicaSyncHalted,
                    EventContext::DN,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::ReplicaSyncHalted,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::ReplicaSyncHalted,
                    EventContext::STATE,
                ),
            ],
        );
    }

    public function test_a_sync_of_the_shared_configuration_refused_as_not_a_node_halts_until_shutdown(): void
    {
        $this->connectionFactory->method('syncsSharedConfiguration')
            ->willReturn(true);
        $this->syncRepl->method('listen')
            ->willThrowException(new OperationException(
                'Content synchronization of the server configuration is not supported.',
                ResultCode::UNWILLING_TO_PERFORM,
            ));
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });

        $this->subject->run();

        self::assertSame(
            [
                [ServerEvent::ReplicaSyncHalted->value],
                ['not_a_node'],
                ['cn=shared'],
            ],
            [
                $this->eventLog->events(),
                $this->eventLog->valuesOf(
                    ServerEvent::ReplicaSyncHalted,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::ReplicaSyncHalted,
                    EventContext::DN,
                ),
            ],
        );
    }

    #[DataProvider('retriedRefusalProvider')]
    public function test_a_refused_sync_that_a_retry_may_get_is_retried(
        bool $syncsSharedConfiguration,
        int $resultCode,
    ): void {
        $this->connectionFactory->method('syncsSharedConfiguration')
            ->willReturn($syncsSharedConfiguration);
        $this->syncRepl->method('listen')
            ->willThrowException(new OperationException(
                'Refused.',
                $resultCode,
            ));
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });

        $this->subject->run();

        self::assertSame(
            [ServerEvent::ReplicaSyncFailed->value],
            $this->eventLog->events(),
        );
    }

    /**
     * @return iterable<string, array{bool, int}>
     */
    public static function retriedRefusalProvider(): iterable
    {
        yield 'the data sync refused' => [
            false,
            ResultCode::UNWILLING_TO_PERFORM,
        ];
        yield 'the shared configuration refused for another reason' => [
            true,
            ResultCode::BUSY,
        ];
    }

    /**
     * @return iterable<string, array{Throwable, string, string}>
     */
    public static function haltProvider(): iterable
    {
        yield 'outside every declared naming context' => [
            new OutsideNamingContextException(new Dn('cn=x,o=elsewhere')),
            'outside_naming_context',
            'cn=x,o=elsewhere',
        ];
        yield 'within a naming context the server owns' => [
            new ServerOwnedContextException(new Dn('cn=x,cn=config')),
            'server_owned_context',
            'cn=x,cn=config',
        ];
        yield 'moved into another naming context' => [
            new CrossContextMoveException(
                new Dn('ou=x,dc=a,dc=com'),
                new Dn('ou=x,dc=b,dc=com'),
            ),
            'cross_context_move',
            'ou=x,dc=b,dc=com',
        ];
        yield 'outside the shared configuration' => [
            new OutsideSharedConfigurationException(new Dn('cn=x,dc=a,dc=com')),
            'outside_shared_configuration',
            'cn=x,dc=a,dc=com',
        ];
    }

    public function test_a_halt_while_persisting_links_nothing_more(): void
    {
        $this->syncRepl->method('listen')
            ->willReturnCallback(function (): void {
                ($this->refreshDoneHandler)(new Session(
                    Session::MODE_LISTEN,
                    null,
                ));

                throw new OutsideNamingContextException(new Dn('cn=x,o=elsewhere'));
            });
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });
        $this->applier->expects(self::once())
            ->method('completeRefresh');
        $this->applier->expects(self::never())
            ->method('linkHeldValues');

        $this->subject->run();
    }

    public function test_an_idle_timeout_while_persisting_reconnects_at_once_without_counting_a_failure(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session, &$syncs): void {
                if (++$syncs > 1) {
                    ($this->shutdown)();

                    return;
                }
                ($this->refreshDoneHandler)($session);

                throw $this->idleTimeout();
            });
        $this->sleeper->expects(self::never())
            ->method('sleep');

        $this->subject->run();

        self::assertSame(
            [ServerEvent::ReplicaIdleReconnect->value],
            $this->eventLog->events(),
        );
        self::assertSame(
            2,
            $syncs,
        );
    }

    public function test_an_idle_timeout_before_the_refresh_completes_counts_as_a_failure(): void
    {
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use (&$syncs): void {
                if (++$syncs > 1) {
                    ($this->shutdown)();

                    return;
                }

                throw $this->idleTimeout();
            });

        $this->subject->run();

        self::assertSame(
            1,
            $this->replicaMetrics()?->consecutiveFailures,
        );
    }

    public function test_a_connected_sync_waits_for_its_schema_before_it_names_it_and_listens(): void
    {
        $steps = [];
        $this->connectionFactory->method('isAwaitingSchema')
            ->willReturnOnConsecutiveCalls(
                true,
                true,
                false,
            );
        $this->sleeper->method('sleep')
            ->willReturnCallback(function () use (&$steps): void {
                $steps[] = 'wait ' . $this->stateAtConnect?->value;
            });
        $this->connectionFactory->method('nameSchema')
            ->willReturnCallback(static function () use (&$steps): void {
                $steps[] = 'name';
            });
        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use (&$steps): void {
                $steps[] = 'listen';
                ($this->shutdown)();
            });

        $this->subject->run();

        self::assertSame(
            [
                'wait connecting',
                'wait connecting',
                'name',
                'listen',
            ],
            $steps,
        );
    }

    public function test_a_stop_while_waiting_for_a_schema_ends_the_sync_before_it_listens(): void
    {
        $this->connectionFactory->method('isAwaitingSchema')
            ->willReturn(true);
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });
        $this->syncRepl->expects(self::never())
            ->method('listen');

        $this->subject->run();
    }

    public function test_the_sync_connection_is_closed_when_a_sync_ends(): void
    {
        $this->syncRepl->method('listen')
            ->willThrowException(new RuntimeException('connection lost'));
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });
        $this->client->expects(self::once())
            ->method('close');

        $this->subject->run();
    }

    public function test_a_stop_during_a_listen_closes_its_connection_for_good(): void
    {
        $this->syncRepl->method('listen')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });
        $this->client->expects(self::exactly(2))
            ->method('close');
        $this->client->expects(self::never())
            ->method('disconnect');

        $this->subject->run();
    }

    public function test_a_stop_while_connecting_closes_that_connection_for_good(): void
    {
        $closed = 0;
        $closedByTheStop = 0;
        $this->client->method('close')
            ->willReturnCallback(static function () use (&$closed): void {
                ++$closed;
            });
        $connectionFactory = $this->createMock(PrimaryConnectionFactory::class);
        $connectionFactory->method('makeClient')
            ->willReturn($this->client);
        $connectionFactory->method('connectSyncRepl')
            ->willReturnCallback(function () use (&$closed, &$closedByTheStop): never {
                ($this->shutdown)();
                $closedByTheStop = $closed;

                throw new ConnectionException('The connection was closed.');
            });
        $this->connectionFactory = $connectionFactory;

        $this->replica()->run();

        self::assertSame(
            1,
            $closedByTheStop,
        );
        self::assertSame(
            [],
            $this->failureContexts(),
        );
    }

    public function test_a_stop_while_the_checkpoint_is_read_connects_to_nothing(): void
    {
        $checkpoint = $this->createMock(ReplicationCheckpointInterface::class);
        $checkpoint->method('read')
            ->willReturnCallback(function (): string {
                ($this->shutdown)();

                return 'cookie-1';
            });
        $this->checkpoint = $checkpoint;
        $this->connectionFactory
            ->expects(self::never())
            ->method('connectSyncRepl');

        $this->replica()->run();
    }

    public function test_a_connection_lost_while_persisting_counts_as_a_failure(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session, &$syncs): void {
                if (++$syncs > 1) {
                    ($this->shutdown)();

                    return;
                }
                ($this->refreshDoneHandler)($session);

                throw new ConnectionException('The connection was reset.');
            });

        $this->subject->run();

        self::assertSame(
            1,
            $this->replicaMetrics()?->consecutiveFailures,
        );
    }

    public function test_a_stop_while_connecting_ends_the_sync_before_it_listens(): void
    {
        $this->connectionFactory = $this->createMock(PrimaryConnectionFactory::class);
        $this->connectionFactory->method('makeClient')
            ->willReturn($this->client);
        $this->connectionFactory->method('connectSyncRepl')
            ->willReturnCallback(function (): SyncRepl {
                ($this->shutdown)();

                return $this->syncRepl;
            });
        $this->syncRepl->expects(self::never())
            ->method('listen');

        $this->replica()->run();
    }

    public function test_an_idle_timeout_during_a_stop_records_no_reconnect(): void
    {
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );

        $this->syncRepl->method('listen')
            ->willReturnCallback(function () use ($session): void {
                ($this->refreshDoneHandler)($session);
                ($this->shutdown)();

                throw $this->idleTimeout();
            });

        $this->subject->run();

        self::assertSame(
            [],
            $this->eventLog->events(),
        );
    }

    public function test_a_failed_sync_records_the_state_it_failed_in_its_failure_count_and_backoff(): void
    {
        $this->syncRepl->method('listen')
            ->willThrowException(new RuntimeException('connection lost'));
        $this->sleeper->method('sleep')
            ->willReturnCallback(function (): void {
                ($this->shutdown)();
            });

        $this->subject->run();

        $failure = $this->failureContexts()[0] ?? [];
        self::assertSame(
            [
                ServerEvent::ReplicaSyncFailed->value,
                'error',
                'refreshing',
                1,
                1.0,
                RuntimeException::class,
            ],
            [
                $failure[EventContext::EVENT] ?? null,
                $failure[EventContext::REASON] ?? null,
                $failure[EventContext::STATE] ?? null,
                $failure[EventContext::CONSECUTIVE_FAILURES] ?? null,
                $failure[EventContext::BACKOFF_SECONDS] ?? null,
                $failure[EventContext::EXCEPTION_CLASS] ?? null,
            ],
        );
    }

    public function test_entries_that_cannot_be_placed_record_a_failure_that_reloads_without_a_backoff(): void
    {
        $entry = $this->createMock(SyncEntryResult::class);
        $session = new Session(
            Session::MODE_LISTEN,
            'from-primary',
        );
        $syncs = 0;

        $this->checkpoint->write('resume-me');
        $this->syncRepl->method('listen')
            ->willReturnCallback(function (Closure $entryHandler) use ($entry, $session, &$syncs): void {
                if (++$syncs === 1) {
                    $entryHandler(
                        $entry,
                        $session,
                    );
                }
                ($this->shutdown)();
            });
        $this->applier->method('apply')
            ->willThrowException(new UnresolvedReplicaMovesException(['cn=b,dc=example,dc=com']));

        $this->subject->run();

        $failure = $this->failureContexts()[0] ?? [];
        self::assertSame(
            [
                'unplaced_entries',
                ['cn=b,dc=example,dc=com'],
                0,
            ],
            [
                $failure[EventContext::REASON] ?? null,
                $failure[EventContext::UNPLACED] ?? null,
                $failure[EventContext::BACKOFF_SECONDS] ?? null,
            ],
        );
    }

    private function replica(
        ?LoggerInterface $logger = null,
        ReconnectBackoff $backoff = new ReconnectBackoff(),
    ): LdapReplica {
        return new LdapReplica(
            connectionFactory: $this->connectionFactory,
            consumer: new ReplicaConsumer(
                $this->applier,
                $this->checkpoint,
                $logger,
            ),
            backoff: new BackoffSleeper(
                $backoff,
                $this->sleeper,
            ),
            status: new ReplicaStatusTracker(
                $this->recorder,
                new NoMetricsFlush(),
                $this->clock,
            ),
            signals: $this->signals,
            events: new EventLogger(
                $this->eventLog,
                EventLogPolicy::default(),
            ),
        );
    }

    private function replicaMetrics(): ?ReplicaMetrics
    {
        return $this->recorder->snapshot()->replica;
    }

    private function idleTimeout(): ConnectionException
    {
        return new ConnectionException(
            'The connection was idle for longer than the read timeout.',
            0,
            new IdleTimeoutException('idle'),
        );
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function failureContexts(): array
    {
        $contexts = [];

        foreach ($this->eventLog->records as $record) {
            if (($record['context'][EventContext::EVENT] ?? null) === ServerEvent::ReplicaSyncFailed->value) {
                $contexts[] = $record['context'];
            }
        }

        return $contexts;
    }
}
