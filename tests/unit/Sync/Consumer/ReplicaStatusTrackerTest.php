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

use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaSession;
use FreeDSx\Ldap\Server\Metrics\Observation\ReplicaState;
use FreeDSx\Ldap\Server\Metrics\Recorder\StoredMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Snapshot\ReplicaMetrics;
use FreeDSx\Ldap\Sync\Consumer\ReplicaStatusTracker;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\Metrics\CountingMetricsFlush;

final class ReplicaStatusTrackerTest extends TestCase
{
    private const START = 1_700_000_000;

    private StoredMetricsRecorder $recorder;

    private CountingMetricsFlush $flush;

    private FrozenClock $clock;

    private ReplicaStatusTracker $subject;

    protected function setUp(): void
    {
        $this->recorder = new StoredMetricsRecorder();
        $this->flush = new CountingMetricsFlush();
        $this->clock = FrozenClock::fromString('@' . self::START);

        $this->subject = new ReplicaStatusTracker(
            $this->recorder,
            $this->flush,
            $this->clock,
        );
    }

    public function test_each_change_of_state_is_recorded_and_sent_on(): void
    {
        $this->subject->connecting();
        $this->subject->refreshing();

        self::assertEquals(
            new ReplicaMetrics(ReplicaState::Refreshing),
            $this->recorder->snapshot()->replica,
        );
        self::assertSame(
            2,
            $this->flush->flushes(),
        );
    }

    public function test_progress_within_the_same_second_is_sent_on_once(): void
    {
        $this->subject->succeeded();
        $this->subject->succeeded();
        $this->clock->setTo($this->clock->now()->modify('+1 second'));
        $this->subject->succeeded();

        self::assertSame(
            2,
            $this->flush->flushes(),
        );
        self::assertSame(
            self::START + 1,
            $this->recorder->snapshot()->replica?->lastSuccessAt,
        );
    }

    public function test_each_failure_counts_up_and_stamps_its_time(): void
    {
        $first = $this->subject->failed();
        $this->clock->setTo($this->clock->now()->modify('+5 seconds'));
        $second = $this->subject->failed();

        self::assertSame(
            [1, 2],
            [$first, $second],
        );
        self::assertEquals(
            new ReplicaMetrics(
                ReplicaState::Retrying,
                0,
                self::START + 5,
                2,
            ),
            $this->recorder->snapshot()->replica,
        );
    }

    public function test_progress_puts_the_failures_behind_it_and_keeps_the_last_failure_time(): void
    {
        $this->subject->failed();
        $this->clock->setTo($this->clock->now()->modify('+5 seconds'));
        $this->subject->succeeded();

        self::assertEquals(
            new ReplicaMetrics(
                ReplicaState::Persisting,
                self::START + 5,
                self::START,
                0,
            ),
            $this->recorder->snapshot()->replica,
        );
    }

    public function test_stopping_keeps_what_the_sync_reached(): void
    {
        $this->subject->succeeded();
        $this->subject->failed();
        $this->subject->stopped();

        self::assertEquals(
            new ReplicaMetrics(
                ReplicaState::Stopped,
                self::START,
                self::START,
                1,
            ),
            $this->recorder->snapshot()->replica,
        );
    }

    public function test_a_tracker_for_the_shared_configuration_sync_records_under_that_sync(): void
    {
        $tracker = new ReplicaStatusTracker(
            $this->recorder,
            $this->flush,
            $this->clock,
            ReplicaSession::Shared,
        );

        $tracker->succeeded();

        self::assertEquals(
            [
                null,
                new ReplicaMetrics(
                    ReplicaState::Persisting,
                    self::START,
                    session: ReplicaSession::Shared,
                ),
            ],
            [
                $this->recorder->snapshot()->replica,
                $this->recorder->snapshot()->sharedSync,
            ],
        );
    }
}
