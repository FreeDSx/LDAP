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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Replica;

use DateInterval;
use DateTimeImmutable;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\LastSuccessPrecision;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class ForwardedStateMergerTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private FrozenClock $clock;

    private ForwardedStateMerger $subject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->subject = $this->mergerWithin(0);
    }

    public function test_a_forwarded_success_alone_leaves_a_recent_stamp_unwritten(): void
    {
        self::assertTrue($this->mergerWithin(60)->merge(
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-50 seconds')),
            ),
            new PasswordPolicy(),
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-5 seconds')),
            ),
        )->isEmpty());
    }

    public function test_a_forwarded_success_stamps_once_the_entry_one_is_as_old_as_the_precision(): void
    {
        $forwarded = $this->clock->now()->modify('-5 seconds');

        self::assertSame(
            ['pwdLastSuccess' => [GeneralizedTime::formatWithFraction($forwarded)]],
            $this->changesByAttribute($this->mergerWithin(60)->merge(
                new UserPasswordState(
                    expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-65 seconds')),
                ),
                new PasswordPolicy(),
                new UserPasswordState(expiration: new ExpirationState(lastSuccess: $forwarded)),
            )),
        );
    }

    public function test_a_forwarded_success_that_drops_failures_stamps_even_a_recent_entry_one(): void
    {
        $forwarded = $this->clock->now()->modify('-5 seconds');

        self::assertSame(
            [
                'pwdFailureTime' => [],
                'pwdLastSuccess' => [GeneralizedTime::formatWithFraction($forwarded)],
            ],
            $this->changesByAttribute($this->mergerWithin(60)->merge(
                new UserPasswordState(
                    lockout: new LockoutState(failureTimes: [$this->clock->now()->modify('-10 seconds')]),
                    expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-50 seconds')),
                ),
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                )),
                new UserPasswordState(expiration: new ExpirationState(lastSuccess: $forwarded)),
            )),
        );
    }

    public function test_a_forward_holding_nothing_new_changes_nothing(): void
    {
        $failure = $this->clock->now()->modify('-10 seconds');
        $success = $this->clock->now()->modify('-50 seconds');

        self::assertTrue($this->subject->merge(
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$failure]),
                expiration: new ExpirationState(lastSuccess: $success),
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            )),
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$failure]),
                expiration: new ExpirationState(lastSuccess: $success),
            ),
        )->isEmpty());
    }

    public function test_a_forward_unions_failures_and_derives_lockout(): void
    {
        $existing = $this->clock->now()->modify('-1 minute');
        $forwarded = $this->clock->now();
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$existing])),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$forwarded])),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertCount(
            2,
            $byAttribute['pwdFailureTime'],
        );
        self::assertNotSame(
            [],
            $byAttribute['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_lock_takes_the_time_of_the_failure_that_trips_it(): void
    {
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.123456Z'));

        $changes = $this->subject->merge(
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [GeneralizedTime::parse('20260520115950.250000Z')]),
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                GeneralizedTime::parse('20260520115959.750000Z'),
                GeneralizedTime::parse('20260520115955.500000Z'),
            ])),
        );

        self::assertSame(
            ['20260520115955.500000Z'],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_late_success_after_the_tripping_failure_ends_the_lock_a_forward_set(): void
    {
        $policy = new PasswordPolicy(lockout: new PasswordLockoutRules(
            enabled: true,
            duration: 600,
            maxFailure: 2,
            failureCountInterval: 60,
        ));
        $failures = [
            GeneralizedTime::parse('20260520115959.000000Z'),
            GeneralizedTime::parse('20260520115959.250000Z'),
        ];
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.500000Z'));
        $locking = $this->subject->merge(
            new UserPasswordState(),
            $policy,
            new UserPasswordState(lockout: new LockoutState(failureTimes: $failures)),
        );
        $lockedAt = GeneralizedTime::parse($this->changesByAttribute($locking)['pwdAccountLockedTime'][0]);

        $this->clock->setTo(GeneralizedTime::parse('20260520120130.000000Z'));
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $lockedAt,
                failureTimes: $failures,
            )),
            $policy,
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: GeneralizedTime::parse('20260520115959.750000Z')),
            ),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'] ?? null,
        );
    }

    public function test_a_forward_is_bounded_by_the_record_limit(): void
    {
        $forwarded = [];
        for ($i = 40; $i > 0; $i--) {
            $forwarded[] = $this->clock->now()->modify("-{$i} seconds");
        }

        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules()),
            new UserPasswordState(lockout: new LockoutState(failureTimes: $forwarded)),
        );

        self::assertCount(
            16,
            $this->changesByAttribute($changes)['pwdFailureTime'],
        );
    }

    public function test_a_forward_beyond_the_record_limit_keeps_the_newest(): void
    {
        $newest = $this->clock->now();
        $oldest = $this->clock->now()->modify('-1 hour');

        // Newest first, since a forwarded set arrives in no guaranteed order.
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(maxRecordedFailure: 1)),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$newest, $oldest])),
        );

        $retained = $this->changesByAttribute($changes)['pwdFailureTime'];

        self::assertSame(
            [GeneralizedTime::formatWithFraction($newest)],
            $retained,
        );
    }

    public function test_a_forward_resending_a_failure_the_entry_holds_changes_nothing(): void
    {
        $existing = $this->clock->now()->modify('-1 minute');
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$existing])),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$existing])),
        );

        self::assertTrue($changes->isEmpty());
    }

    public function test_a_forwarded_success_clears_the_failures_it_supersedes(): void
    {
        $beforeSuccess = $this->clock->now()->modify('-2 minutes');
        $success = GeneralizedTime::parse('20260520115900.250000Z');
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$beforeSuccess])),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(expiration: new ExpirationState(lastSuccess: $success)),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertSame(
            [],
            $byAttribute['pwdFailureTime'],
        );
        self::assertSame(
            ['20260520115900.250000Z'],
            $byAttribute['pwdLastSuccess'],
        );
    }

    public function test_a_forwarded_success_clears_a_failure_at_the_same_instant(): void
    {
        $success = GeneralizedTime::parse('20260520115900.250000Z');
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [
                    $success,
                    $success->modify('+1 microsecond'),
                ]),
                expiration: new ExpirationState(lastSuccess: $success),
            ),
        );

        self::assertSame(
            ['20260520115900.250001Z'],
            $this->changesByAttribute($changes)['pwdFailureTime'],
        );
    }

    public function test_a_forwarded_success_at_the_instant_of_the_lock_ends_it(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
                failureCountInterval: 20,
            )),
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-30 seconds')),
            ),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_success_keeps_later_failures_locked(): void
    {
        $beforeSuccess = $this->clock->now()->modify('-2 minutes');
        $success = $this->clock->now()->modify('-1 minute');
        $afterSuccess = $this->clock->now();
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$beforeSuccess])),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$afterSuccess]),
                expiration: new ExpirationState(lastSuccess: $success),
            ),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertCount(
            1,
            $byAttribute['pwdFailureTime'],
        );
        self::assertNotSame(
            [],
            $byAttribute['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_success_clears_a_failure_driven_lock(): void
    {
        $beforeSuccess = $this->clock->now()->modify('-2 minutes');
        $success = $this->clock->now()->modify('-1 minute');
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-90 seconds'),
                failureTimes: [$beforeSuccess],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(expiration: new ExpirationState(lastSuccess: $success)),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertSame(
            [],
            $byAttribute['pwdFailureTime'],
        );
        self::assertSame(
            [],
            $byAttribute['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_keeps_a_lock_whose_failures_aged_out_of_the_count_interval(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-10 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-12 seconds'),
                    $this->clock->now()->modify('-11 seconds'),
                    $this->clock->now()->modify('-10 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
                failureCountInterval: 5,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->clock->now()])),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forwarded_success_from_before_every_failure_of_a_lock_keeps_it(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-55 seconds')),
            ),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forwarded_success_between_the_failures_of_a_lock_ends_it(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-35 seconds')),
            ),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'] ?? null,
        );
    }

    public function test_a_forwarded_success_within_the_count_interval_between_the_failures_of_a_lock_ends_it(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
                failureCountInterval: 60,
            )),
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-45 seconds')),
            ),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'] ?? null,
        );
    }

    public function test_a_forwarded_success_older_than_the_count_interval_keeps_the_lock(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-80 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-100 seconds'),
                    $this->clock->now()->modify('-90 seconds'),
                    $this->clock->now()->modify('-80 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
                failureCountInterval: 60,
            )),
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-95 seconds')),
            ),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_clears_a_lock_whose_duration_has_lapsed(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-400 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-402 seconds'),
                    $this->clock->now()->modify('-401 seconds'),
                    $this->clock->now()->modify('-400 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->clock->now()])),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'] ?? null,
        );
    }

    public function test_a_forward_never_sets_a_lock_that_has_already_lapsed(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(25),
                $this->minutesAgo(24),
            ])),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 900,
                maxFailure: 3,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(23),
                $this->minutesAgo(5),
            ])),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $byAttribute,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->minutesAgo(5))],
            $byAttribute['pwdFailureTime'],
        );
    }

    public function test_a_forward_counts_again_from_the_lapse_of_a_lock_it_would_have_set(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(25),
                $this->minutesAgo(24),
            ])),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 900,
                maxFailure: 3,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(23),
                $this->minutesAgo(5),
                $this->minutesAgo(4),
                $this->minutesAgo(3),
            ])),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->minutesAgo(3))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_keeps_no_failures_toward_a_lock_that_lapsed_before_it_arrived(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 900,
                maxFailure: 3,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(25),
                $this->minutesAgo(24),
                $this->minutesAgo(23),
            ])),
        );

        self::assertTrue($changes->isEmpty());
    }

    public function test_a_forward_counts_again_after_each_lock_it_would_have_set_lapses(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 30,
                maxFailure: 2,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-9 seconds'),
                $this->clock->now()->modify('-150 seconds'),
                $this->clock->now()->modify('-200 seconds'),
                $this->clock->now()->modify('-10 seconds'),
                $this->clock->now()->modify('-149 seconds'),
                $this->clock->now()->modify('-199 seconds'),
            ])),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-9 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_failure_during_a_lock_does_not_count_toward_the_next_one(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 120,
                maxFailure: 3,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-200 seconds'),
                $this->clock->now()->modify('-199 seconds'),
                $this->clock->now()->modify('-198 seconds'),
                $this->clock->now()->modify('-150 seconds'),
                $this->clock->now()->modify('-60 seconds'),
                $this->clock->now()->modify('-59 seconds'),
            ])),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_lock_lapses_in_the_whole_second_its_duration_ends(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 30,
                maxFailure: 2,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                GeneralizedTime::parse('20260520115911.000000Z'),
                GeneralizedTime::parse('20260520115912.700000Z'),
                GeneralizedTime::parse('20260520115942.200000Z'),
                GeneralizedTime::parse('20260520115943.000000Z'),
            ])),
        );

        self::assertSame(
            ['20260520115943.000000Z'],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_late_forward_locks_on_failures_within_the_count_interval_of_each_other(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 2,
                failureCountInterval: 60,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-70 seconds'),
                $this->clock->now()->modify('-65 seconds'),
            ])),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-65 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_does_not_count_failures_further_apart_than_the_count_interval(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 2,
                failureCountInterval: 60,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-100 seconds'),
                $this->clock->now()->modify('-30 seconds'),
            ])),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_keeps_the_lock_its_failures_trip_after_they_age_out_of_the_count_interval(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 2,
                failureCountInterval: 60,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-100 seconds'),
                $this->clock->now()->modify('-95 seconds'),
                $this->clock->now()->modify('-30 seconds'),
            ])),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-95 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_measures_the_count_interval_between_failures_in_whole_seconds(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 2,
                failureCountInterval: 60,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                GeneralizedTime::parse('20260520115800.900000Z'),
                GeneralizedTime::parse('20260520115900.100000Z'),
            ])),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_failures_after_a_forwarded_success_lock_again_once_the_lock_it_ended_has_lapsed(): void
    {
        $changes = $this->subject->merge(
            $this->lockedOnThreeFailuresLongAgo(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [
                    $this->clock->now()->modify('-250 seconds'),
                    $this->clock->now()->modify('-240 seconds'),
                    $this->clock->now()->modify('-230 seconds'),
                ]),
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-350 seconds')),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-230 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_failures_after_a_forwarded_success_that_splits_a_lapsed_lock_count_toward_the_next(): void
    {
        $changes = $this->subject->merge(
            $this->lockedOnThreeFailuresLongAgo(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$this->clock->now()->modify('-250 seconds')]),
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-415 seconds')),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-250 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_success_older_than_the_count_interval_that_splits_a_lapsed_lock_keeps_the_later_failures(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-80 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-160 seconds'),
                    $this->clock->now()->modify('-90 seconds'),
                    $this->clock->now()->modify('-80 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 60,
                maxFailure: 3,
                failureCountInterval: 100,
            )),
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$this->clock->now()->modify('-10 seconds')]),
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-150 seconds')),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-10 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_failure_from_before_a_lapsed_entry_lock_still_counts(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-78 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-116 seconds'),
                    $this->clock->now()->modify('-78 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 30,
                maxFailure: 2,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-118 seconds'),
                $this->clock->now()->modify('-26 seconds'),
            ])),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-26 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_does_not_count_the_entry_failures_of_a_lapsed_lock(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-92 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-92 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 20,
                maxFailure: 2,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-19 seconds'),
            ])),
        );

        self::assertSame(
            [],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_merged_failures_are_the_entrys_and_the_replicas_since_the_latest_success(): void
    {
        self::assertEquals(
            [
                $this->clock->now()->modify('-20 seconds'),
                $this->clock->now()->modify('-10 seconds'),
            ],
            $this->subject->mergedFailures(
                new UserPasswordState(lockout: new LockoutState(failureTimes: [
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-20 seconds'),
                ])),
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 5,
                )),
                new UserPasswordState(
                    lockout: new LockoutState(failureTimes: [
                        $this->clock->now()->modify('-10 seconds'),
                    ]),
                    expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-30 seconds')),
                ),
            ),
        );
    }

    public function test_merged_failures_drop_those_before_the_entrys_later_success(): void
    {
        self::assertEquals(
            [
                $this->clock->now()->modify('-20 seconds'),
                $this->clock->now()->modify('-10 seconds'),
            ],
            $this->subject->mergedFailures(
                new UserPasswordState(
                    lockout: new LockoutState(failureTimes: [
                        $this->clock->now()->modify('-40 seconds'),
                        $this->clock->now()->modify('-28 seconds'),
                        $this->clock->now()->modify('-20 seconds'),
                    ]),
                    expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-25 seconds')),
                ),
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 5,
                )),
                new UserPasswordState(
                    lockout: new LockoutState(failureTimes: [
                        $this->clock->now()->modify('-10 seconds'),
                    ]),
                    expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-30 seconds')),
                ),
            ),
        );
    }

    public function test_merged_failures_drop_those_at_or_before_the_entrys_unlock(): void
    {
        self::assertEquals(
            [$this->clock->now()->modify('-10 seconds')],
            $this->subject->mergedFailures(
                new UserPasswordState(
                    lockout: new LockoutState(unlockedAt: $this->clock->now()->modify('-20 seconds')),
                ),
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 5,
                )),
                new UserPasswordState(lockout: new LockoutState(failureTimes: [
                    $this->clock->now()->modify('-30 seconds'),
                    $this->clock->now()->modify('-20 seconds'),
                    $this->clock->now()->modify('-10 seconds'),
                ])),
            ),
        );
    }

    public function test_forwarded_failures_from_before_an_unlock_do_not_lock_again(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(unlockedAt: $this->clock->now()->modify('-10 seconds'))),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-30 seconds'),
                $this->clock->now()->modify('-20 seconds'),
            ])),
        );

        self::assertTrue($changes->isEmpty());
    }

    public function test_forwarded_failures_after_an_unlock_lock_again(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(unlockedAt: $this->clock->now()->modify('-30 seconds'))),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-20 seconds'),
                $this->clock->now()->modify('-10 seconds'),
            ])),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-10 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'] ?? null,
        );
    }

    public function test_a_forward_without_a_success_keeps_a_lock_older_than_the_entry_success(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(
                lockout: new LockoutState(
                    lockedAt: $this->clock->now()->modify('-30 seconds'),
                    failureTimes: [
                        $this->clock->now()->modify('-50 seconds'),
                        $this->clock->now()->modify('-40 seconds'),
                        $this->clock->now()->modify('-30 seconds'),
                    ],
                ),
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-10 seconds')),
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 300,
                maxFailure: 3,
            )),
            new UserPasswordState(),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forwarded_success_and_the_failures_after_it_restamp_the_lock(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-120 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-140 seconds'),
                    $this->clock->now()->modify('-130 seconds'),
                    $this->clock->now()->modify('-120 seconds'),
                ],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                duration: 600,
                maxFailure: 3,
            )),
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [
                    $this->clock->now()->modify('-80 seconds'),
                    $this->clock->now()->modify('-70 seconds'),
                    $this->clock->now()->modify('-60 seconds'),
                ]),
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-90 seconds')),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-60 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forwarded_lock_takes_the_tripping_failure_the_record_limit_trims_away(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-4 seconds'),
                $this->clock->now()->modify('-3 seconds'),
            ])),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 3,
                maxRecordedFailure: 3,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('-2 seconds'),
                $this->clock->now()->modify('-1 second'),
            ])),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('-2 seconds'))],
            $this->changesByAttribute($changes)['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_without_a_success_keeps_a_lock_after_the_failure_threshold_is_raised(): void
    {
        $changes = $this->subject->merge(
            $this->lockedOnThreeFailuresSinceYesterday(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 5,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->clock->now()])),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_without_a_success_keeps_a_lock_after_lockout_is_turned_off(): void
    {
        $changes = $this->subject->merge(
            $this->lockedOnThreeFailuresSinceYesterday(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: false,
                maxFailure: 3,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->clock->now()])),
        );

        self::assertArrayNotHasKey(
            'pwdAccountLockedTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_adds_the_grace_logins_the_entry_lacks(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(expiration: new ExpirationState(graceUseTimes: [$this->minutesAgo(3)])),
            new PasswordPolicy(expiration: new PasswordExpirationRules(graceAuthnLimit: 3)),
            new UserPasswordState(expiration: new ExpirationState(graceUseTimes: [
                $this->minutesAgo(3),
                $this->minutesAgo(1),
            ])),
        );

        self::assertSame(
            [
                GeneralizedTime::formatWithFraction($this->minutesAgo(3)),
                GeneralizedTime::formatWithFraction($this->minutesAgo(1)),
            ],
            $this->changesByAttribute($changes)['pwdGraceUseTime'],
        );
    }

    public function test_a_forward_adds_the_oldest_grace_logins_up_to_the_grace_limit(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(expiration: new PasswordExpirationRules(graceAuthnLimit: 2)),
            new UserPasswordState(expiration: new ExpirationState(graceUseTimes: [
                $this->minutesAgo(1),
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ])),
        );

        self::assertSame(
            [
                GeneralizedTime::formatWithFraction($this->minutesAgo(3)),
                GeneralizedTime::formatWithFraction($this->minutesAgo(2)),
            ],
            $this->changesByAttribute($changes)['pwdGraceUseTime'],
        );
    }

    public function test_a_forward_adds_no_grace_logins_once_the_grace_limit_is_reached(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(expiration: new ExpirationState(graceUseTimes: [$this->minutesAgo(3)])),
            new PasswordPolicy(expiration: new PasswordExpirationRules(graceAuthnLimit: 1)),
            new UserPasswordState(expiration: new ExpirationState(graceUseTimes: [$this->minutesAgo(1)])),
        );

        self::assertArrayNotHasKey(
            'pwdGraceUseTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_adds_no_grace_logins_when_the_policy_allows_none(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(),
            new PasswordPolicy(),
            new UserPasswordState(expiration: new ExpirationState(graceUseTimes: [$this->minutesAgo(1)])),
        );

        self::assertArrayNotHasKey(
            'pwdGraceUseTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_forward_of_grace_logins_the_entry_holds_changes_none(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(expiration: new ExpirationState(graceUseTimes: [$this->minutesAgo(1)])),
            new PasswordPolicy(expiration: new PasswordExpirationRules(graceAuthnLimit: 3)),
            new UserPasswordState(expiration: new ExpirationState(graceUseTimes: [$this->minutesAgo(1)])),
        );

        self::assertArrayNotHasKey(
            'pwdGraceUseTime',
            $this->changesByAttribute($changes),
        );
    }

    public function test_a_permanent_lock_is_never_cleared_by_a_forward(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->clock->now(),
                permanentlyLocked: true,
                failureTimes: [$this->clock->now()],
            )),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 2,
            )),
            new UserPasswordState(expiration: new ExpirationState(lastSuccess: $this->clock->now())),
        );

        self::assertTrue($changes->isEmpty());
    }

    public function test_a_forward_observed_under_a_replaced_password_is_dropped_with_its_success(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$this->clock->now()->modify('-2 minutes')]),
                expiration: new ExpirationState(changedAt: $this->clock->now()),
            ),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$this->clock->now()->modify('-1 minute')]),
                expiration: new ExpirationState(
                    changedAt: $this->clock->now()->modify('-1 day'),
                    lastSuccess: $this->clock->now(),
                ),
            ),
        );

        self::assertTrue($changes->isEmpty());
    }

    public function test_a_forward_observed_under_the_current_password_is_applied(): void
    {
        $version = $this->clock->now()->modify('-1 day');
        $changes = $this->subject->merge(
            new UserPasswordState(expiration: new ExpirationState(changedAt: $version)),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$this->clock->now()->modify('-1 minute')]),
                expiration: new ExpirationState(changedAt: $version),
            ),
        );

        $byAttribute = $this->changesByAttribute($changes);

        self::assertArrayHasKey(
            'pwdAccountLockedTime',
            $byAttribute,
        );
        self::assertNotSame(
            [],
            $byAttribute['pwdAccountLockedTime'],
        );
    }

    public function test_a_forward_without_a_password_version_is_dropped_once_the_entry_has_one(): void
    {
        $changes = $this->subject->merge(
            new UserPasswordState(expiration: new ExpirationState(changedAt: $this->clock->now())),
            new PasswordPolicy(lockout: new PasswordLockoutRules(
                enabled: true,
                maxFailure: 1,
            )),
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->clock->now()->modify('-1 minute')])),
        );

        self::assertTrue($changes->isEmpty());
    }

    private function minutesAgo(int $minutes): DateTimeImmutable
    {
        return $this->clock
            ->now()
            ->sub(new DateInterval(sprintf(
                'PT%dM',
                $minutes,
            )));
    }

    private function lockedOnThreeFailuresSinceYesterday(): UserPasswordState
    {
        return new UserPasswordState(
            lockout: new LockoutState(
                lockedAt: $this->clock->now()->modify('-30 seconds'),
                failureTimes: [
                    $this->clock->now()->modify('-50 seconds'),
                    $this->clock->now()->modify('-40 seconds'),
                    $this->clock->now()->modify('-30 seconds'),
                ],
            ),
            expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-1 day')),
        );
    }

    private function lockedOnThreeFailuresLongAgo(): UserPasswordState
    {
        return new UserPasswordState(lockout: new LockoutState(
            lockedAt: $this->clock->now()->modify('-400 seconds'),
            failureTimes: [
                $this->clock->now()->modify('-420 seconds'),
                $this->clock->now()->modify('-410 seconds'),
                $this->clock->now()->modify('-400 seconds'),
            ],
        ));
    }

    private function mergerWithin(int $precision): ForwardedStateMerger
    {
        return new ForwardedStateMerger(
            clock: $this->clock,
            lockout: $this->fromContainer(
                FailureLockout::class,
                [ClockInterface::class => $this->clock],
            ),
            precision: new LastSuccessPrecision(max(
                0,
                $precision,
            )),
        );
    }

    /**
     * @return array<string, string[]>
     */
    private function changesByAttribute(OperationalChanges $changes): array
    {
        $byAttribute = [];

        foreach ($changes->changes as $change) {
            $byAttribute[$change->getAttribute()->getName()] = $change->getAttribute()->getValues();
        }

        return $byAttribute;
    }
}
