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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordPolicy\Constraint;

use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraint;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\PasswordPolicy\RecordingPasswordChangeConstraint;

final class PasswordChangeConstraintChainTest extends TestCase
{
    public function test_empty_chain_returns_allow(): void
    {
        $chain = new PasswordChangeConstraintChain(
            [],
            [],
        );

        self::assertEquals(
            PasswordPolicyOutcome::allow(),
            $chain->evaluateBeforeVerification($this->attempt()),
        );
    }

    public function test_all_passing_constraints_return_allow(): void
    {
        $passing = $this->stubConstraint(null);

        $chain = new PasswordChangeConstraintChain(
            [],
            [
                $passing,
                $passing,
                $passing,
            ],
        );

        self::assertEquals(
            PasswordPolicyOutcome::allow(),
            $chain->evaluateAfterVerification($this->attempt()),
        );
    }

    public function test_each_stage_answers_only_for_its_own_constraints(): void
    {
        $before = new RecordingPasswordChangeConstraint();
        $chain = new PasswordChangeConstraintChain(
            [$before],
            [
                $this->stubConstraint(PasswordPolicyOutcome::deny(
                    PwdPolicyError::PASSWORD_TOO_SHORT,
                    ResultCode::CONSTRAINT_VIOLATION,
                    'after',
                )),
            ],
        );

        self::assertEquals(
            PasswordPolicyOutcome::allow(),
            $chain->evaluateBeforeVerification($this->attempt()),
        );
        self::assertSame(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            $chain->evaluateAfterVerification($this->attempt())->errorCode,
        );
        self::assertCount(
            1,
            $before->invocations,
        );
    }

    public function test_first_denying_constraint_short_circuits(): void
    {
        $firstDeny = $this->stubConstraint(
            PasswordPolicyOutcome::deny(
                PwdPolicyError::PASSWORD_TOO_SHORT,
                ResultCode::CONSTRAINT_VIOLATION,
                'first',
            ),
        );
        $secondDeny = $this->stubConstraint(
            PasswordPolicyOutcome::deny(
                PwdPolicyError::PASSWORD_IN_HISTORY,
                ResultCode::CONSTRAINT_VIOLATION,
                'second',
            ),
        );

        $chain = new PasswordChangeConstraintChain(
            [],
            [
                $firstDeny,
                $secondDeny,
            ],
        );

        $outcome = $chain->evaluateAfterVerification($this->attempt());

        self::assertSame(
            PwdPolicyError::PASSWORD_TOO_SHORT,
            $outcome->errorCode,
        );
    }

    public function test_passing_chain_visits_every_constraint(): void
    {
        $first = new RecordingPasswordChangeConstraint();
        $second = new RecordingPasswordChangeConstraint();
        $third = new RecordingPasswordChangeConstraint();

        $chain = new PasswordChangeConstraintChain(
            [],
            [
                $first,
                $second,
                $third,
            ],
        );
        $chain->evaluateAfterVerification($this->attempt());

        self::assertCount(
            1,
            $first->invocations,
        );
        self::assertCount(
            1,
            $second->invocations,
        );
        self::assertCount(
            1,
            $third->invocations,
        );
    }

    public function test_passes_attempt_through(): void
    {
        $state = new UserPasswordState();
        $policy = new PasswordPolicy();
        $constraint = new RecordingPasswordChangeConstraint();

        $given = $this->attempt(
            state: $state,
            policy: $policy,
            oldPassword: 'oldpw',
            isSelf: false,
        );

        $chain = new PasswordChangeConstraintChain(
            [$constraint],
            [],
        );
        $chain->evaluateBeforeVerification($given);

        self::assertSame(
            [$given],
            $constraint->invocations,
        );
    }

    private function attempt(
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

    private function stubConstraint(?PasswordPolicyOutcome $outcome): PasswordChangeConstraint
    {
        $stub = $this->createMock(PasswordChangeConstraint::class);
        $stub
            ->method('check')
            ->willReturn($outcome);

        return $stub;
    }
}
