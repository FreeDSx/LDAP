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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart\RestartBackoff;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Shared\WorkerStarts;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\ClockAdvancingSleeper;

use function sprintf;

final class RestartBackoffTest extends TestCase
{
    use RequiresExtensionsTrait;

    private FrozenClock $clock;

    private ClockAdvancingSleeper $sleeper;

    private RecordingLogger $eventLog;

    private RestartBackoff $subject;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->clock = FrozenClock::fromString('2026-01-01T00:00:00Z');
        $this->sleeper = new ClockAdvancingSleeper($this->clock);
        $this->eventLog = new RecordingLogger();
        $this->subject = new RestartBackoff(
            new WorkerStarts(2),
            new RestartPolicy(
                new ExponentialBackoff(
                    base: 0.5,
                    max: 30.0,
                    jitter: 0.0,
                ),
                10_000,
            ),
            $this->clock,
            $this->sleeper,
            new EventLogger(
                $this->eventLog,
                EventLogPolicy::default(),
            ),
        );
    }

    public function test_a_first_start_does_not_wait(): void
    {
        $this->subject->awaitStart(0);

        self::assertSame(
            [[], []],
            [
                $this->sleeper->durations,
                $this->eventLog->valuesOf(
                    ServerEvent::ProcessRestartDelayed,
                    'worker_id',
                ),
            ],
        );
    }

    public function test_a_worker_whose_predecessor_ended_soon_after_starting_waits_and_says_so(): void
    {
        $this->startAfter(0);
        $this->startAfter(1_000);

        self::assertSame(
            [
                [0.5],
                [0],
                [1],
                [0.5],
            ],
            [
                $this->sleeper->durations,
                $this->eventLog->valuesOf(
                    ServerEvent::ProcessRestartDelayed,
                    'worker_id',
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::ProcessRestartDelayed,
                    EventContext::CONSECUTIVE_FAILURES,
                ),
                $this->delays(),
            ],
        );
    }

    public function test_each_further_early_end_doubles_the_wait_up_to_its_ceiling(): void
    {
        $this->startAfter(0);
        for ($restart = 0; $restart < 9; $restart++) {
            $this->startAfter(1_000);
        }

        self::assertSame(
            [0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0],
            $this->delays(),
        );
    }

    public function test_a_worker_whose_predecessor_ran_a_while_starts_at_once_and_resets_the_wait(): void
    {
        $this->startAfter(0);
        $this->startAfter(1_000);
        $this->startAfter(1_000);
        $this->startAfter(10_000);
        $this->startAfter(1_000);

        self::assertSame(
            [0.5, 1.0, 0.5],
            $this->delays(),
        );
    }

    public function test_a_start_counts_from_the_end_of_its_wait(): void
    {
        $this->startAfter(0);
        $this->startAfter(1_000);
        $this->startAfter(9_800);

        self::assertSame(
            [0.5, 1.0],
            $this->delays(),
        );
    }

    public function test_each_worker_slot_keeps_its_own_count(): void
    {
        $this->startAfter(0);
        $this->startAfter(1_000);
        $this->subject->awaitStart(1);

        self::assertSame(
            [0.5],
            $this->delays(),
        );
    }

    public function test_a_stopped_worker_neither_waits_nor_reports_a_delay(): void
    {
        $this->startAfter(0);
        $this->subject->stop();
        $this->startAfter(1_000);

        self::assertSame(
            [[], []],
            [
                $this->sleeper->durations,
                $this->delays(),
            ],
        );
    }

    private function startAfter(int $milliseconds): void
    {
        $this->clock->setTo($this->clock->now()->modify(sprintf(
            '+%d milliseconds',
            $milliseconds,
        )));
        $this->subject->awaitStart(0);
    }

    /**
     * @return list<mixed>
     */
    private function delays(): array
    {
        return $this->eventLog->valuesOf(
            ServerEvent::ProcessRestartDelayed,
            EventContext::BACKOFF_SECONDS,
        );
    }
}
