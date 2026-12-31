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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\Counter;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessCounters;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\WorkerBalance;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\ClockAdvancingSleeper;

final class WorkerBalanceTest extends TestCase
{
    private const WORKERS = 2;

    private const TASK_PROCESS = 1;

    private const POOL = 1;

    private ProcessCounters $counters;

    private FrozenClock $clock;

    private ClockAdvancingSleeper $sleeper;

    protected function setUp(): void
    {
        $this->counters = new ProcessCounters(SharedFile::openForEach(self::WORKERS + self::TASK_PROCESS + self::POOL));
        $this->clock = FrozenClock::fromString('2026-01-01 00:00:00');
        $this->sleeper = new ClockAdvancingSleeper($this->clock);
    }

    public function test_a_worker_up_to_two_clients_ahead_does_not_wait(): void
    {
        $this->holdClients(
            other: 4,
            own: 6,
        );

        $this->balance($this->sleeper)->awaitTurn();

        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_the_process_for_background_tasks_is_not_waited_for(): void
    {
        $this->holdClients(
            other: 9,
            own: 9,
        );

        $this->balance($this->sleeper)->awaitTurn();

        self::assertSame(
            [],
            $this->sleeper->durations,
        );
    }

    public function test_a_worker_waits_only_until_it_is_no_longer_too_far_ahead(): void
    {
        $this->holdClients(
            other: 0,
            own: 5,
        );
        $sleeper = new CallbackSleeper(function (): void {
            $this->sleeper->sleep(0.0);
            $this->counters->set(
                Counter::HeldConnections,
                5 - count($this->sleeper->durations),
            );
        });

        $this->balance($sleeper)->awaitTurn();

        self::assertCount(
            3,
            $this->sleeper->durations,
        );
    }

    public function test_an_idle_worker_too_far_ahead_waits_about_two_milliseconds_for_each_client(): void
    {
        $this->holdClients(
            other: 0,
            own: 5,
        );
        $subject = $this->balance($this->sleeper);

        $subject->awaitTurn();
        $this->sleeper->sleep(0.001);
        $subject->awaitTurn();

        self::assertEqualsWithDelta(
            0.002 + 0.001 + 0.002,
            array_sum($this->sleeper->durations),
            0.0006,
        );
    }

    public function test_a_busy_worker_does_not_wait_again_for_as_long_as_its_wait_took_too_long(): void
    {
        $this->holdClients(
            other: 0,
            own: 5,
        );
        $subject = $this->balance(new CallbackSleeper(fn() => $this->sleeper->sleep(0.4)));

        $subject->awaitTurn();
        $this->clock->setTo($this->clock->now()->modify('+390 milliseconds'));
        $subject->awaitTurn();
        $waitsBefore = count($this->sleeper->durations);
        $this->clock->setTo($this->clock->now()->modify('+10 milliseconds'));
        $subject->awaitTurn();

        self::assertSame(
            [1, 2],
            [$waitsBefore, count($this->sleeper->durations)],
        );
    }

    public function test_a_clock_set_back_an_hour_ends_the_wait_and_only_skips_waits_for_a_second(): void
    {
        $this->holdClients(
            other: 0,
            own: 5,
        );
        $waits = 0;
        $subject = $this->balance(new CallbackSleeper(function () use (&$waits): void {
            $waits++;
            $this->clock->setTo($this->clock->now()->modify('-1 hour'));
        }));

        $subject->awaitTurn();
        $this->clock->setTo($this->clock->now()->modify('+1 second'));
        $subject->awaitTurn();

        self::assertSame(
            2,
            $waits,
        );
    }

    private function holdClients(
        int $other,
        int $own,
    ): void {
        foreach ([$other, $own] as $worker => $clients) {
            $this->counters->claim($worker);
            $this->counters->set(
                Counter::HeldConnections,
                $clients,
            );
        }
    }

    private function balance(SleeperInterface $sleeper): WorkerBalance
    {
        return new WorkerBalance(
            $this->counters,
            $sleeper,
            $this->clock,
            self::WORKERS,
        );
    }
}
