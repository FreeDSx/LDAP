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
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\BindSuccessRecorder;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\LastSuccessPrecision;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordChangeRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ChangeState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\UniquePolicyTimeFactory;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\FindsPolicyChangesTrait;

final class BindSuccessRecorderTest extends TestCase
{
    use FindsPolicyChangesTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private FrozenClock $clock;

    private BindSuccessRecorder $subject;

    private BindSuccessRecorder $precise;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $uniqueTimes = $this->createMock(UniquePolicyTimeFactory::class);

        // Return the plain frozen instant so generated grace values are the second stamped with .000000.
        $uniqueTimes
            ->method('next')
            ->willReturnCallback(fn(): DateTimeImmutable => $this->clock->now());

        $this->subject = new BindSuccessRecorder(
            clock: $this->clock,
            uniqueTimes: $uniqueTimes,
            precision: new LastSuccessPrecision(0),
        );
        $this->precise = new BindSuccessRecorder(
            clock: $this->clock,
            uniqueTimes: $uniqueTimes,
            precision: new LastSuccessPrecision(60),
        );
    }

    public function test_a_success_leaves_a_recent_stamp_unwritten_when_it_changes_nothing_else(): void
    {
        $result = $this->precise->record(
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-59 seconds')),
            ),
            new PasswordPolicy(),
        );

        self::assertSame(
            [false, true],
            [$result->outcome->denied, $result->changes->isEmpty()],
        );
    }

    public function test_a_success_stamps_again_once_the_stored_one_is_as_old_as_the_precision(): void
    {
        $result = $this->precise->record(
            new UserPasswordState(
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-60 seconds')),
            ),
            new PasswordPolicy(),
        );

        self::assertSame(
            GeneralizedTime::formatWithFraction($this->clock->now()),
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
            )->getAttribute()->firstValue(),
        );
    }

    public function test_a_success_that_clears_failures_stamps_even_a_recent_last_success(): void
    {
        $result = $this->precise->record(
            new UserPasswordState(
                lockout: new LockoutState(failureTimes: [$this->clock->now()->modify('-10 seconds')]),
                expiration: new ExpirationState(lastSuccess: $this->clock->now()->modify('-20 seconds')),
            ),
            new PasswordPolicy(),
        );

        self::assertSame(
            [
                GeneralizedTime::formatWithFraction($this->clock->now()),
                true,
            ],
            [
                $this->findChange(
                    $result->changes->changes,
                    PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
                )->getAttribute()->firstValue(),
                $this->findChange(
                    $result->changes->changes,
                    PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                )->isReset(),
            ],
        );
    }

    public function test_a_grace_login_stamps_even_a_recent_last_success(): void
    {
        $result = $this->precise->record(
            new UserPasswordState(expiration: new ExpirationState(
                changedAt: $this->minutesAgo(120),
                lastSuccess: $this->clock->now()->modify('-20 seconds'),
            )),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    graceAuthnLimit: 3,
                ),
            ),
        );

        self::assertNotNull($this->findChangeOrNull(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
        ));
    }

    public function test_stamps_last_success_to_the_microsecond(): void
    {
        $this->clock->setTo(GeneralizedTime::parse('20260520120000.123456Z'));

        $result = $this->subject->record(
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        self::assertFalse($result->outcome->denied);
        self::assertSame(
            '20260520120000.123456Z',
            $this->findChange(
                $result->changes->changes,
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
            )->getAttribute()->firstValue(),
        );
    }

    public function test_clears_prior_failures_and_lock(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(
                lockedAt: $this->minutesAgo(120),
                failureTimes: [$this->minutesAgo(5)],
            )),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertTrue($this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        )->isReset());
        self::assertTrue($this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        )->isReset());
    }

    public function test_does_not_clear_permanent_lock(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(lockout: new LockoutState(permanentlyLocked: true)),
            new PasswordPolicy(),
        );

        self::assertNull($this->findChangeOrNull(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        ));
    }

    public function test_expired_with_no_grace_denies(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(expiration: new ExpirationState(changedAt: $this->minutesAgo(120))),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxAge: 3600),
            ),
        );

        self::assertTrue($result->outcome->denied);
        self::assertSame(
            PwdPolicyError::PASSWORD_EXPIRED,
            $result->outcome->errorCode,
        );
        self::assertTrue($result->changes->isEmpty());
    }

    public function test_expired_within_grace_returns_remaining(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(expiration: new ExpirationState(changedAt: $this->minutesAgo(120))),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    graceAuthnLimit: 3,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertSame(
            2,
            $result->outcome->graceRemaining,
        );
        $graceChange = $this->findChange(
            $result->changes->changes,
            PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $graceChange->getAttribute()->getValues(),
        );
    }

    public function test_within_warning_returns_seconds_remaining(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(expiration: new ExpirationState(changedAt: $this->minutesAgo(50))),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    expireWarning: 1200,
                ),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertSame(
            600,
            $result->outcome->timeBeforeExpiration,
        );
    }

    public function test_outside_warning_window_returns_null(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(expiration: new ExpirationState(changedAt: $this->minutesAgo(10))),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(
                    maxAge: 3600,
                    expireWarning: 600,
                ),
            ),
        );

        self::assertNull($result->outcome->timeBeforeExpiration);
    }

    public function test_must_change_propagates_error_code(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(change: new ChangeState(mustChange: true)),
            new PasswordPolicy(
                change: new PasswordChangeRules(mustChange: true),
            ),
        );

        self::assertFalse($result->outcome->denied);
        self::assertSame(
            PwdPolicyError::CHANGE_AFTER_RESET,
            $result->outcome->errorCode,
        );
    }

    public function test_ignores_pwd_reset_when_the_policy_does_not_require_a_change(): void
    {
        $result = $this->subject->record(
            new UserPasswordState(change: new ChangeState(mustChange: true)),
            new PasswordPolicy(),
        );

        self::assertNull($result->outcome->errorCode);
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
