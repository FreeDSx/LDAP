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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Bind;

use DateTimeImmutable;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;

final class FailureLockoutTest extends TestCase
{
    private const NOW = '2026-05-20T12:00:00Z';

    private FrozenClock $clock;

    private FailureLockout $subject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->subject = new FailureLockout($this->clock);
    }

    public function test_a_permanent_lock_is_always_in_effect(): void
    {
        self::assertTrue($this->subject->isLockoutEffective(
            new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
            $this->lockedForSeconds(1),
        ));
    }

    public function test_a_timed_lock_is_in_effect_until_its_duration_ends(): void
    {
        self::assertTrue($this->subject->isLockoutEffective(
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->secondsAgo(59))),
            $this->lockedForSeconds(60),
        ));
    }

    public function test_a_timed_lock_is_not_in_effect_once_its_duration_ends(): void
    {
        self::assertFalse($this->subject->isLockoutEffective(
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->secondsAgo(60))),
            $this->lockedForSeconds(60),
        ));
    }

    public function test_a_timed_lock_past_its_duration_has_expired(): void
    {
        self::assertTrue($this->subject->hasExpiredLock(
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->secondsAgo(60))),
            $this->lockedForSeconds(60),
        ));
    }

    public function test_a_lock_still_in_effect_has_not_expired(): void
    {
        self::assertFalse($this->subject->hasExpiredLock(
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->secondsAgo(59))),
            $this->lockedForSeconds(60),
        ));
    }

    public function test_an_account_without_a_lock_has_no_expired_lock(): void
    {
        self::assertFalse($this->subject->hasExpiredLock(
            new UserPasswordState(),
            $this->lockedForSeconds(60),
        ));
    }

    public function test_failures_the_count_interval_no_longer_covers_are_trimmed(): void
    {
        self::assertEquals(
            [$this->secondsAgo(59)],
            $this->subject->trimFailuresToInterval(
                [
                    $this->secondsAgo(60),
                    $this->secondsAgo(59),
                ],
                new PasswordPolicy(lockout: new PasswordLockoutRules(failureCountInterval: 60)),
            ),
        );
    }

    public function test_every_failure_is_kept_without_a_count_interval(): void
    {
        $failures = [
            $this->secondsAgo(86400),
            $this->secondsAgo(1),
        ];

        self::assertEquals(
            $failures,
            $this->subject->trimFailuresToInterval(
                $failures,
                new PasswordPolicy(),
            ),
        );
    }

    public function test_the_count_interval_is_measured_in_whole_seconds(): void
    {
        self::assertFalse($this->subject->isWithinFailureCountInterval(
            $this->clock->now()->modify('-1 microsecond'),
            $this->clock->now(),
            new PasswordPolicy(lockout: new PasswordLockoutRules(failureCountInterval: 1)),
        ));
    }

    public function test_the_record_limit_keeps_the_newest_failures_in_order(): void
    {
        self::assertEquals(
            [
                $this->secondsAgo(2),
                $this->secondsAgo(1),
            ],
            $this->subject->trimFailuresToRecordLimit(
                [
                    $this->secondsAgo(1),
                    $this->secondsAgo(3),
                    $this->secondsAgo(2),
                ],
                new PasswordPolicy(lockout: new PasswordLockoutRules(maxRecordedFailure: 2)),
            ),
        );
    }

    public function test_the_record_limit_keeps_sixteen_failures_when_the_policy_names_none(): void
    {
        $failures = array_map(
            fn(int $seconds): DateTimeImmutable => $this->secondsAgo($seconds),
            range(
                17,
                1,
            ),
        );

        self::assertEquals(
            array_slice(
                $failures,
                1,
            ),
            $this->subject->trimFailuresToRecordLimit(
                $failures,
                new PasswordPolicy(),
            ),
        );
    }

    public function test_the_record_limit_never_drops_below_the_lockout_threshold(): void
    {
        self::assertCount(
            4,
            $this->subject->trimFailuresToRecordLimit(
                array_map(
                    fn(int $seconds): DateTimeImmutable => $this->secondsAgo($seconds),
                    range(
                        5,
                        1,
                    ),
                ),
                new PasswordPolicy(lockout: new PasswordLockoutRules(
                    maxFailure: 4,
                    maxRecordedFailure: 2,
                )),
            ),
        );
    }

    /**
     * @param int<0, max> $duration
     */
    private function lockedForSeconds(int $duration): PasswordPolicy
    {
        return new PasswordPolicy(lockout: new PasswordLockoutRules(duration: $duration));
    }

    private function secondsAgo(int $seconds): DateTimeImmutable
    {
        return $this->clock
            ->now()
            ->modify(sprintf(
                '-%d seconds',
                $seconds,
            ));
    }
}
