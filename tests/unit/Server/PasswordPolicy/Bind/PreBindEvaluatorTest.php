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
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\FailureLockout;
use FreeDSx\Ldap\Server\PasswordPolicy\Bind\PreBindEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordExpirationRules;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class PreBindEvaluatorTest extends TestCase
{
    use ServerContainerTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private FrozenClock $clock;

    private PreBindEvaluator $subject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);
        $this->subject = new PreBindEvaluator(
            clock: $this->clock,
            lockout: $this->fromContainer(
                FailureLockout::class,
                [ClockInterface::class => $this->clock],
            ),
        );
    }

    public function test_unlocked_account_allows(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        self::assertFalse($outcome->denied);
    }

    public function test_permanently_locked_denies(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(permanentlyLocked: true),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertTrue($outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $outcome->errorCode,
        );
        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $outcome->ldapResultCode,
        );
    }

    public function test_locked_without_duration_denies(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(accountLockedAt: $this->minutesAgo(5)),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(enabled: true),
            ),
        );

        self::assertTrue($outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $outcome->errorCode,
        );
    }

    public function test_locked_within_duration_denies(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(accountLockedAt: $this->minutesAgo(5)),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertTrue($outcome->denied);
    }

    public function test_locked_exactly_the_duration_ago_allows(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(accountLockedAt: $this->clock->now()->modify('-3600 seconds')),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertFalse($outcome->denied);
    }

    public function test_locked_past_duration_allows(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(accountLockedAt: $this->minutesAgo(120)),
            new PasswordPolicy(
                lockout: new PasswordLockoutRules(
                    enabled: true,
                    duration: 3600,
                ),
            ),
        );

        self::assertFalse($outcome->denied);
    }

    public function test_idle_account_is_locked(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(
                changedAt: $this->minutesAgo(120),
                lastSuccess: $this->minutesAgo(120),
            ),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        self::assertTrue($outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $outcome->errorCode,
        );
    }

    public function test_idle_locks_exactly_at_max_idle(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(lastSuccess: $this->minutesAgo(60)),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        self::assertTrue($outcome->denied);
    }

    public function test_every_pre_bind_refusal_answers_like_a_wrong_password(): void
    {
        $refusals = [
            'locked' => [
                new UserPasswordState(permanentlyLocked: true),
                new PasswordPolicy(lockout: new PasswordLockoutRules(enabled: true)),
            ],
            'idle' => [
                new UserPasswordState(lastSuccess: $this->minutesAgo(120)),
                new PasswordPolicy(expiration: new PasswordExpirationRules(maxIdle: 3600)),
            ],
            'not yet valid' => [
                new UserPasswordState(startTime: $this->clock->now()->add(new DateInterval('PT1H'))),
                new PasswordPolicy(),
            ],
            'no longer valid' => [
                new UserPasswordState(endTime: $this->clock->now()),
                new PasswordPolicy(),
            ],
        ];

        foreach ($refusals as $refusal => [$state, $policy]) {
            $outcome = $this->subject->evaluate(
                $state,
                $policy,
            );

            self::assertSame(
                [true, ResultCode::INVALID_CREDENTIALS, 'Invalid credentials.'],
                [$outcome->denied, $outcome->ldapResultCode, $outcome->diagnostic],
                $refusal,
            );
        }
    }

    public function test_denies_as_locked_exactly_at_the_end_time(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(endTime: $this->clock->now()),
            new PasswordPolicy(),
        );

        self::assertTrue($outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $outcome->errorCode,
        );
    }

    public function test_denies_as_locked_before_the_start_time(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(startTime: $this->clock->now()->add(new DateInterval('PT1S'))),
            new PasswordPolicy(),
        );

        self::assertTrue($outcome->denied);
        self::assertSame(
            PwdPolicyError::ACCOUNT_LOCKED,
            $outcome->errorCode,
        );
    }

    public function test_idle_baseline_ignores_a_recent_password_change(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(
                changedAt: $this->minutesAgo(1),
                lastSuccess: $this->minutesAgo(120),
            ),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        self::assertTrue($outcome->denied);
    }

    public function test_idle_baseline_falls_back_to_the_change_time(): void
    {
        $outcome = $this->subject->evaluate(
            new UserPasswordState(changedAt: $this->minutesAgo(1)),
            new PasswordPolicy(
                expiration: new PasswordExpirationRules(maxIdle: 3600),
            ),
        );

        self::assertFalse($outcome->denied);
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
