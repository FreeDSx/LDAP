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

use DateTimeImmutable;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\LocalStateSupersession;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;

final class LocalStateSupersessionTest extends TestCase
{
    private LocalStateSupersession $subject;

    protected function setUp(): void
    {
        $this->subject = new LocalStateSupersession();
    }

    public function test_is_superseded_by_an_authoritative_lock(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105080000Z')]));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                lockout: new LockoutState(lockedAt: $this->at('20250105080100Z')),
            ),
        ));
    }

    public function test_is_superseded_by_an_authoritative_lock_at_its_newest_failure(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [
            $this->at('20250105080000Z'),
            $this->at('20250105080200Z'),
        ]));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                lockout: new LockoutState(lockedAt: $this->at('20250105080200Z')),
            ),
        ));
    }

    public function test_is_not_superseded_by_an_authoritative_lock_that_lapsed_before_its_newest_failure(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(
            lockedAt: $this->at('20250105080200Z'),
            failureTimes: [
                $this->at('20250105080000Z'),
                $this->at('20250105080200Z'),
            ],
        ));

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105080100Z'))),
            new PasswordLockoutRules(duration: 60),
        ));
    }

    public function test_is_superseded_by_an_authoritative_lock_in_force_at_its_newest_failure(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [
            $this->at('20250105080000Z'),
            $this->at('20250105080130Z'),
        ]));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105080100Z'))),
            new PasswordLockoutRules(duration: 60),
        ));
    }

    public function test_is_superseded_by_an_authoritative_lock_without_a_duration_whatever_its_age(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105090000Z')]));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105080000Z'))),
            new PasswordLockoutRules(duration: 0),
        ));
    }

    public function test_local_lock_is_superseded_by_a_password_change(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(
                lockedAt: $this->at('20250105080000Z'),
                failureTimes: [$this->at('20250105080000Z')],
            ),
            expiration: new ExpirationState(changedAt: $this->at('20250101120000Z')),
        );

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: $this->at('20250105090000Z')),
            ),
        ));
    }

    public function test_local_lock_is_superseded_by_a_reset_stamped_earlier_in_the_failures_second(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(
                lockedAt: $this->at('20250105080000Z'),
                failureTimes: [$this->at('20250105080000.500000Z')],
            ),
            expiration: new ExpirationState(changedAt: $this->at('20250101120000Z')),
        );

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: $this->at('20250105080000.100000Z')),
            ),
        ));
    }

    public function test_local_lock_is_superseded_by_a_newer_success(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(
            lockedAt: $this->at('20250105080000Z'),
            failureTimes: [$this->at('20250105080000Z')],
        ));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->at('20250105090000Z')),
            ),
        ));
    }

    public function test_local_lock_is_superseded_by_an_unlock_after_its_failures(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(
            lockedAt: $this->at('20250105080000Z'),
            failureTimes: [$this->at('20250105080000Z')],
        ));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                lockout: new LockoutState(unlockedAt: $this->at('20250105090000Z')),
            ),
        ));
    }

    public function test_local_failures_are_superseded_by_an_unlock_at_the_instant_of_the_newest(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(failureTimes: [$this->at('20250105080000.500000Z')]),
        );

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                lockout: new LockoutState(unlockedAt: $this->at('20250105080000.500000Z')),
            ),
        ));
    }

    public function test_a_failure_after_an_unlock_keeps_the_local_state(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [
            $this->at('20250105080000Z'),
            $this->at('20250105100000Z'),
        ]));

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                lockout: new LockoutState(unlockedAt: $this->at('20250105090000Z')),
            ),
        ));
    }

    public function test_a_local_lock_is_superseded_once_the_entry_holds_every_failure_after_an_unlock(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(
            lockedAt: $this->at('20250105100000Z'),
            failureTimes: [
                $this->at('20250105080000Z'),
                $this->at('20250105080100Z'),
                $this->at('20250105100000Z'),
            ],
        ));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(lockout: new LockoutState(
                failureTimes: [$this->at('20250105100000Z')],
                unlockedAt: $this->at('20250105090000Z'),
            )),
        ));
    }

    public function test_a_local_lock_without_failures_is_superseded_by_an_unlock_after_it(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105080000Z')));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                lockout: new LockoutState(unlockedAt: $this->at('20250105090000Z')),
            ),
        ));
    }

    public function test_a_local_lock_without_failures_is_kept_over_an_unlock_before_it(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(lockedAt: $this->at('20250105090000Z')));

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                lockout: new LockoutState(unlockedAt: $this->at('20250105080000Z')),
            ),
        ));
    }

    public function test_local_lock_is_kept_while_the_entry_holds_the_same_password(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(
                lockedAt: $this->at('20250105080000Z'),
                failureTimes: [$this->at('20250105080000Z')],
            ),
            expiration: new ExpirationState(changedAt: $this->at('20250101120000Z')),
        );

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: $this->at('20250101120000Z')),
            ),
        ));
    }

    public function test_sub_threshold_failures_are_kept_until_reset(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105080000Z')]));

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(),
        ));
    }

    public function test_sub_threshold_failures_are_superseded_by_a_newer_success(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105080000Z')]));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->at('20250105080100Z')),
            ),
        ));
    }

    public function test_a_success_predating_the_failure_does_not_supersede(): void
    {
        $local = new UserPasswordState(lockout: new LockoutState(failureTimes: [$this->at('20250105080000Z')]));

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->at('20250105075900Z')),
            ),
        ));
    }

    public function test_failures_are_superseded_by_a_success_at_the_same_instant(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(failureTimes: [$this->at('20250105080000.500000Z')]),
        );

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.500000Z')),
            ),
        ));
    }

    public function test_a_success_a_microsecond_before_the_failure_does_not_supersede(): void
    {
        $local = new UserPasswordState(
            lockout: new LockoutState(failureTimes: [$this->at('20250105080000.500000Z')]),
        );

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.499999Z')),
            ),
        ));
    }

    public function test_empty_local_state_is_always_superseded(): void
    {
        self::assertTrue($this->subject->isSuperseded(
            new UserPasswordState(),
            new UserPasswordState(),
        ));
    }

    public function test_a_grace_login_the_entry_lacks_keeps_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(),
        ));
    }

    public function test_grace_logins_the_entry_holds_retire_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(graceUseTimes: [
                    $this->at('20250105070000Z'),
                    $this->at('20250105080000.250000Z'),
                ]),
            ),
        ));
    }

    public function test_a_grace_login_in_the_second_of_one_the_entry_holds_keeps_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(graceUseTimes: [
                    $this->at('20250105080000.750000Z'),
                ]),
            ),
        ));
    }

    public function test_a_success_newer_than_the_entrys_keeps_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.250000Z')),
        );

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.249999Z')),
            ),
        ));
    }

    public function test_a_success_the_entry_holds_retires_the_local_state(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.250000Z')),
        );

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->at('20250105080000.250000Z')),
            ),
        ));
    }

    public function test_owed_state_outlasts_a_lock_on_the_entry(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertFalse($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                lockout: new LockoutState(lockedAt: $this->at('20250105080100Z')),
            ),
        ));
    }

    public function test_owed_state_is_retired_by_a_permanent_lock(): void
    {
        $local = new UserPasswordState(
            expiration: new ExpirationState(graceUseTimes: [$this->at('20250105080000.250000Z')]),
        );

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                lockout: new LockoutState(permanentlyLocked: true),
            ),
        ));
    }

    public function test_owed_state_is_retired_by_a_password_change(): void
    {
        $local = new UserPasswordState(expiration: new ExpirationState(
            changedAt: $this->at('20250101120000Z'),
            graceUseTimes: [$this->at('20250105080000.250000Z')],
            lastSuccess: $this->at('20250105080000.250000Z'),
        ));

        self::assertTrue($this->subject->isSuperseded(
            $local,
            new UserPasswordState(
                expiration: new ExpirationState(changedAt: $this->at('20250105090000Z')),
            ),
        ));
    }

    private function at(string $generalizedTime): DateTimeImmutable
    {
        return GeneralizedTime::parse($generalizedTime);
    }
}
