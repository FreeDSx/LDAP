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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy;

use DateInterval;
use DateTimeImmutable;
use DateTimeZone;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\HistoryEntry;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicyEngine;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordQualityRules;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\FindsPolicyChangesTrait;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\RecordingPasswordChangeConstraint;

final class PasswordPolicyEngineTest extends TestCase
{
    use FindsPolicyChangesTrait;

    private const NOW = '2026-05-20T12:00:00Z';

    private FrozenClock $clock;

    private PasswordPolicyEngine $subject;

    protected function setUp(): void
    {
        $this->clock = FrozenClock::fromString(self::NOW);

        $this->subject = new PasswordPolicyEngine(
            clock: $this->clock,
            changeConstraints: new PasswordChangeConstraintChain([]),
        );
    }

    public function test_evaluatePasswordChange_delegates_to_constraint_chain(): void
    {
        $deny = PasswordPolicyOutcome::deny(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            ResultCode::CONSTRAINT_VIOLATION,
            'denied',
        );
        $engine = $this->engineWith($this->stubConstraint($deny));

        $outcome = $engine->evaluatePasswordChange($this->changeAttempt());

        self::assertSame(
            $deny,
            $outcome,
        );
    }

    public function test_evaluatePasswordChange_chain_null_returns_allow(): void
    {
        $outcome = $this
            ->engineWith($this->stubConstraint(null))
            ->evaluatePasswordChange($this->changeAttempt());

        self::assertFalse($outcome->denied);
    }

    public function test_evaluatePasswordChange_passes_attempt_through(): void
    {
        $state = new UserPasswordState();
        $policy = new PasswordPolicy();
        $constraint = new RecordingPasswordChangeConstraint();

        $given = $this->changeAttempt(
            state: $state,
            policy: $policy,
            oldPassword: 'oldpw',
            isSelf: false,
        );

        $this->engineWith($constraint)->evaluatePasswordChange($given);

        self::assertSame(
            [$given],
            $constraint->invocations,
        );
    }

    public function test_recordPasswordChange_stamps_changed_time(): void
    {
        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        $change = $this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
        );
        self::assertSame(
            [GeneralizedTime::formatWithFraction($this->clock->now())],
            $change->getAttribute()->getValues(),
        );
    }

    public function test_recordPasswordChange_stamps_changed_time_to_the_microsecond(): void
    {
        $this->clock->setTo(new DateTimeImmutable('2026-05-20T12:00:00.123456Z'));

        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(),
        );

        self::assertSame(
            ['20260520120000.123456Z'],
            $this->findChange(
                $changes->changes,
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            )->getAttribute()->getValues(),
        );
    }

    public function test_recordPasswordChange_zero_history_emits_no_history_change(): void
    {
        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 0),
            ),
        );

        self::assertNull($this->findChangeOrNull(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_HISTORY,
        ));
    }

    public function test_recordPasswordChange_prepends_and_trims_history(): void
    {
        $oldest = $this->historyEntry(
            $this->minutesAgo(180),
            '{BCRYPT}old1',
        );
        $newer = $this->historyEntry(
            $this->minutesAgo(60),
            '{BCRYPT}old2',
        );

        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}replaced'],
            new UserPasswordState(history: [
                $newer,
                $oldest,
            ]),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 2),
            ),
        );

        $historyChange = $this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_HISTORY,
        );
        $values = $historyChange->getAttribute()->getValues();
        self::assertCount(
            2,
            $values,
        );
        self::assertStringContainsString(
            '{BCRYPT}replaced',
            $values[0],
        );
        self::assertStringContainsString(
            '{BCRYPT}old2',
            $values[1],
        );
    }

    public function test_recordPasswordChange_clears_must_change_failure_and_lock(): void
    {
        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(
                accountLockedAt: $this->minutesAgo(5),
                failureTimes: [$this->minutesAgo(2)],
                graceUseTimes: [$this->minutesAgo(1)],
                mustChange: true,
            ),
            new PasswordPolicy(),
        );

        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_RESET,
        )->isReset());
        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        )->isReset());
        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        )->isReset());
        self::assertTrue($this->findChange(
            $changes->changes,
            PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        )->isReset());
    }

    public function test_recordPasswordChange_clean_state_emits_only_changed_time(): void
    {
        $changes = $this->subject->recordPasswordChange(
            ['{BCRYPT}hashed'],
            new UserPasswordState(),
            new PasswordPolicy(
                quality: new PasswordQualityRules(inHistory: 0),
            ),
        );

        self::assertCount(
            1,
            $changes->changes,
        );
        self::assertSame(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            $changes->changes[0]->getAttribute()->getName(),
        );
    }

    private function changeAttempt(
        ?UserPasswordState $state = null,
        ?PasswordPolicy $policy = null,
        ?string $oldPassword = null,
        bool $isSelf = true,
    ): PasswordChangeAttempt {
        return new PasswordChangeAttempt(
            newPassword: 'newpw',
            oldPassword: $oldPassword,
            state: $state ?? new UserPasswordState(),
            policy: $policy ?? new PasswordPolicy(),
            isSelf: $isSelf,
        );
    }

    private function engineWith(PasswordChangeConstraint $constraint): PasswordPolicyEngine
    {
        return new PasswordPolicyEngine(
            clock: $this->clock,
            changeConstraints: new PasswordChangeConstraintChain([$constraint]),
        );
    }

    private function minutesAgo(int $minutes): DateTimeImmutable
    {
        return $this->clock
            ->now()
            ->sub(new DateInterval(sprintf('PT%dM', $minutes)));
    }

    private function historyEntry(
        DateTimeImmutable $when,
        string $stored,
    ): HistoryEntry {
        return HistoryEntry::forStoredPassword(
            $when->setTimezone(new DateTimeZone('UTC')),
            $stored,
        );
    }

    private function stubConstraint(?PasswordPolicyOutcome $outcome): PasswordChangeConstraint
    {
        $stub = $this->createMock(PasswordChangeConstraint::class);
        $stub
            ->method('check')
            ->willReturn($outcome);

        return $stub;
    }
}
