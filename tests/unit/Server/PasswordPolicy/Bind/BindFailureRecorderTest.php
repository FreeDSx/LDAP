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

use DateInterval;
use DateTimeImmutable;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindFailureRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UniquePolicyTimeFactory;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\FindsPolicyChangesTrait;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class BindFailureRecorderTest extends TestCase
{
    use FindsPolicyChangesTrait;
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private FrozenClock $clock;

    private BindFailureRecorder $subject;

    private BindFailureRecorder $stampingSubject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $lockout = $this->fromContainer(
            FailureLockout::class,
            [ClockInterface::class => $this->clock],
        );
        $uniqueTimes = $this->createMock(UniquePolicyTimeFactory::class);

        // Return the plain frozen instant so generated failure values are the second stamped with .000000.
        $uniqueTimes
            ->method('next')
            ->willReturnCallback(fn(): DateTimeImmutable => $this->clock->now());

        $this->subject = new BindFailureRecorder(
            clock: $this->clock,
            lockout: $lockout,
            uniqueTimes: $uniqueTimes,
        );
        $this->stampingSubject = new BindFailureRecorder(
            clock: $this->clock,
            lockout: $lockout,
            uniqueTimes: UniquePolicyTimeFactory::afterNewest($this->clock),
        );
    }

    public function test_a_lock_takes_the_time_of_a_failure_moved_to_the_next_microsecond(): void
    {
        $result = $this->stampingSubject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->clock->now()])),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 2,
                ),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now()->modify('+1 microsecond'))],
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_a_lock_takes_the_current_time_when_the_failure_is_stamped_past_a_later_one(): void
    {
        $result = $this->stampingSubject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->clock->now()->modify('+20 seconds'),
                $this->clock->now()->modify('+21 seconds'),
            ])),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_appends_failure_time(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        $change = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $change->getAttribute()->getValues(),
        );
    }

    public function test_trims_failures_outside_interval(): void
    {
        $stale = $this->minutesAgo(120);
        $recent = $this->minutesAgo(2);

        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $stale,
                $recent,
            ])),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 5,
                    failureCountInterval: 3600,
                ),
            ),
        );

        $change = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        );
        self::assertSame(
            [
                GeneralizedTime::formatWithFraction($recent),
                GeneralizedTime::formatWithFraction($this->clock->now()),
            ],
            $change->getAttribute()->getValues(),
        );
    }

    public function test_keeps_only_the_newest_failures_when_nothing_else_bounds_them(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: $this->failuresMinutesAgo(40))),
            new PasswordPolicy(lockout: new PasswordLockoutRules()),
        );
        $values = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        )->getAttribute()->getValues();

        self::assertCount(
            16,
            $values,
        );
        self::assertSame(
            GeneralizedTime::formatWithFraction($this->clock->now()),
            $values[15],
        );
        self::assertSame(
            GeneralizedTime::formatWithFraction($this->minutesAgo(15)),
            $values[0],
        );
    }

    public function test_keeps_enough_failures_for_a_lockout_threshold_above_the_default(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: $this->failuresMinutesAgo(40))),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 25,
                ),
            ),
        );

        self::assertCount(
            25,
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_keeps_what_the_policy_asks_it_to_record(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: $this->failuresMinutesAgo(40))),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(maxRecordedFailure: 3),
            ),
        );

        self::assertCount(
            3,
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_at_threshold_trips_lockout(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ])),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertTrue($result->outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $result->outcome->errorCode,
        );
        $lockChange = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $lockChange->getAttribute()->getValues(),
        );
    }

    public function test_below_threshold_does_not_lock(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->minutesAgo(2)])),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertNull($this->findChangeOrNull(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        ));
    }

    public function test_lockout_disabled_never_trips(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ])),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: false,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertNull($this->findChangeOrNull(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        ));
    }

    public function test_already_locked_does_not_re_lock(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->minutesAgo(5),
                failureTimes: [
                    $this->minutesAgo(3),
                    $this->minutesAgo(2),
                ],
            )),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertNull($this->findChangeOrNull(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        ));
    }

    public function test_first_failure_delays_by_min_delay(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    minDelay: 2,
                    maxDelay: 60,
                ),
            ),
        );

        self::assertSame(
            2.0,
            $result->delaySeconds,
        );
    }

    public function test_delay_doubles_with_each_failure(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ])),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    minDelay: 2,
                    maxDelay: 60,
                ),
            ),
        );

        self::assertSame(
            8.0,
            $result->delaySeconds,
        );
    }

    public function test_delay_is_capped_at_max_delay(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(failureTimes: [
                $this->minutesAgo(6),
                $this->minutesAgo(5),
                $this->minutesAgo(4),
                $this->minutesAgo(3),
                $this->minutesAgo(2),
            ])),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    minDelay: 5,
                    maxDelay: 20,
                ),
            ),
        );

        self::assertSame(
            20.0,
            $result->delaySeconds,
        );
    }

    public function test_no_delay_when_delays_unset(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    maxFailure: 3,
                ),
            ),
        );

        self::assertSame(
            0.0,
            $result->delaySeconds,
        );
    }

    public function test_no_delay_when_max_delay_unset(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    minDelay: 5,
                ),
            ),
        );

        self::assertSame(
            0.0,
            $result->delaySeconds,
        );
    }

    /**
     * @return list<DateTimeImmutable>
     */
    private function failuresMinutesAgo(int $count): array
    {
        $times = [];

        for ($minutes = $count; $minutes > 0; $minutes--) {
            $times[] = $this->minutesAgo($minutes);
        }

        return $times;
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
}
