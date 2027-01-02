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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Observation\ConnectionObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Server\Metrics\Store\SharedFileMetricsStore;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Forked\ForkedProcessStarter;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PooledProcessInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PoolProcesses;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\ProcessPool;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\ProcessSlot;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\Counter;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessCounters;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessMetrics;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Ldap\Server\System\Files\SharedTexts;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;
use FreeDSx\Socket\SocketServerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\FailingLogger;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\UnforkedChildForker;

use const SIGKILL;
use const SIGTERM;

final class ProcessPoolTest extends TestCase
{
    use RequiresExtensionsTrait;

    private ProcessCounters $counters;

    private SharedFileMetricsStore $storeOfPool;

    private SharedFileMetricsStore $storeOfWorker;

    private SharedFileMetricsStore $storeOfReader;

    private FrozenClock $clock;

    private RecordingLogger $eventLog;

    private SocketServerInterface $listener;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->counters = new ProcessCounters(SharedFile::openForEach(3));
        $files = SharedFile::openForEach(3);
        $this->storeOfPool = new SharedFileMetricsStore(new SharedTexts($files));
        $this->storeOfWorker = new SharedFileMetricsStore(new SharedTexts($files));
        $this->storeOfReader = new SharedFileMetricsStore(new SharedTexts($files));
        $this->clock = FrozenClock::fromString('2026-01-01T00:00:00Z');
        $this->eventLog = new RecordingLogger();
        $this->listener = $this->createStub(SocketServerInterface::class);
    }

    public function test_a_killed_process_is_reported_no_longer_counted_and_replaced(): void
    {
        $forker = new UnforkedChildForker(exit: null);
        $subject = $this->poolWith(
            $forker,
            $this->eventLog,
        );
        $subject->startDue($this->listener);
        $this->counters->claim(0);
        $this->counters->set(
            Counter::HeldConnections,
            5,
        );

        $forker->children[0]->kill();
        $subject->reap();
        $this->passRestartDelay();
        $subject->startDue($this->listener);

        self::assertSame(
            [[SIGKILL], 0, 3],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::ProcessLost,
                    EventContext::SIGNAL,
                ),
                $this->counters->total(Counter::HeldConnections),
                $forker->starts,
            ],
        );
    }

    public function test_the_metrics_of_a_killed_process_show_it_has_ended_before_another_replaces_it(): void
    {
        $forker = new UnforkedChildForker(exit: null);
        $subject = $this->poolWith(
            $forker,
            $this->eventLog,
        );
        $subject->startDue($this->listener);
        $worker = new StoredMetricsRecorder($this->storeOfWorker);
        (new ProcessMetrics(
            $worker,
            $this->storeOfWorker,
        ))->beginWorker(1);
        $worker->record(ConnectionObservation::Opened);
        $worker->record(new ReplicaMetrics(ReplicaState::Persisting));
        $this->storeOfWorker->publish();

        $forker->children[1]->kill();
        $subject->reap();
        $snapshot = (new StoredMetricsRecorder($this->storeOfReader))->snapshot();

        self::assertSame(
            [0, 1, ReplicaState::Stopped],
            [
                $snapshot->connections->active,
                $snapshot->connections->total,
                $snapshot->replica?->state,
            ],
        );
    }

    public function test_a_process_that_cannot_be_forked_is_reported_and_tried_again_after_a_delay(): void
    {
        $forker = new UnforkedChildForker(
            failingStarts: 1,
            exit: null,
        );
        $subject = $this->poolWith(
            $forker,
            $this->eventLog,
        );

        $subject->startDue($this->listener);
        $subject->startDue($this->listener);
        $startsBeforeTheDelay = $forker->starts;
        $this->passRestartDelay();
        $subject->startDue($this->listener);

        self::assertSame(
            [['not_started'], 1, 2],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::ProcessLost,
                    EventContext::REASON,
                ),
                $startsBeforeTheDelay,
                $forker->starts,
            ],
        );
    }

    public function test_a_kill_ends_every_process_even_when_the_log_fails(): void
    {
        $forker = new UnforkedChildForker(exit: null);
        $subject = $this->poolWith(
            $forker,
            new FailingLogger(),
        );
        $subject->startDue($this->listener);

        $failure = null;
        try {
            $subject->kill();
        } catch (RuntimeException $e) {
            $failure = $e->getMessage();
        }

        self::assertSame(
            ['the log could not be written', SIGKILL, SIGKILL, false],
            [
                $failure,
                $forker->children[0]->reap()?->signal,
                $forker->children[1]->reap()?->signal,
                $subject->isRunning(),
            ],
        );
    }

    public function test_only_a_process_ended_by_another_signal_is_reported_once_the_pool_stops(): void
    {
        $forker = new UnforkedChildForker(exit: new ChildExit(signal: SIGTERM));
        $subject = $this->poolWith(
            $forker,
            $this->eventLog,
        );
        $subject->startDue($this->listener);
        $forker->children[0]->kill();

        $subject->stop();
        $subject->reap();

        self::assertSame(
            [SIGKILL],
            $this->eventLog->valuesOf(
                ServerEvent::ProcessLost,
                EventContext::SIGNAL,
            ),
        );
    }

    public function test_an_exit_code_is_reported_unless_the_process_has_reported_its_error(): void
    {
        $forker = new UnforkedChildForker(exit: null);
        $subject = $this->poolWith(
            $forker,
            $this->eventLog,
        );
        $subject->startDue($this->listener);

        $forker->children[0]->end(new ChildExit(1));
        $forker->children[1]->end(new ChildExit(PoolProcesses::REPORTED_ERROR_EXIT_CODE));
        $subject->reap();

        self::assertSame(
            [1],
            $this->eventLog->valuesOf(
                ServerEvent::ProcessLost,
                EventContext::EXIT_CODE,
            ),
        );
    }

    private function passRestartDelay(): void
    {
        $this->clock->setTo($this->clock->now()->modify('+1 second'));
    }

    private function poolWith(
        UnforkedChildForker $forker,
        LoggerInterface $logger,
    ): ProcessPool {
        $process = $this->createStub(PooledProcessInterface::class);
        $events = new EventLogger(
            $logger,
            EventLogPolicy::default(),
        );

        return new ProcessPool(
            [$this->slot(0), $this->slot(1)],
            new ForkedProcessStarter(
                new PoolProcesses(
                    [$process, $process],
                    $events,
                ),
                $forker,
            ),
            $this->counters,
            new ProcessMetrics(
                new StoredMetricsRecorder($this->storeOfPool),
                $this->storeOfPool,
            ),
            $this->clock,
            $events,
        );
    }

    private function slot(int $id): ProcessSlot
    {
        return new ProcessSlot(
            $id,
            new RestartTracker(new RestartPolicy(
                new ExponentialBackoff(
                    base: 0.5,
                    max: 30.0,
                    jitter: 0.0,
                ),
                earlyEndMilliseconds: 10_000,
            )),
        );
    }
}
