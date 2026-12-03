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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use PHPUnit\Framework\TestCase;

final class RecordedOutcomeTest extends TestCase
{
    public function test_carries_both_outcome_and_changes(): void
    {
        $outcome = PasswordPolicyOutcome::allow();
        $changes = OperationalChanges::none();

        $recorded = new RecordedOutcome(
            $outcome,
            $changes,
        );

        self::assertSame(
            $outcome,
            $recorded->outcome,
        );
        self::assertSame(
            $changes,
            $recorded->changes,
        );
    }

    public function test_an_unstored_copy_keeps_the_decision_and_its_delay_but_none_of_its_changes(): void
    {
        $outcome = PasswordPolicyOutcome::allowWithGraceWarning(2);
        $recorded = new RecordedOutcome(
            $outcome,
            OperationalChanges::of(Change::replace(
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
                '20260520120000Z',
            )),
            1.5,
        );

        $unstored = $recorded->unstored();

        self::assertSame(
            [
                $outcome,
                1.5,
                true,
                false,
            ],
            [
                $unstored->outcome,
                $unstored->delaySeconds,
                $unstored->changes->isEmpty(),
                $unstored->stored,
            ],
        );
    }

    public function test_a_copy_with_other_changes_keeps_the_decision_its_delay_and_whether_it_was_stored(): void
    {
        $outcome = PasswordPolicyOutcome::allowWithGraceWarning(2);
        $changes = OperationalChanges::of(Change::reset(PasswordPolicyOid::NAME_PWD_FAILURE_TIME));
        $recorded = new RecordedOutcome(
            $outcome,
            OperationalChanges::none(),
            1.5,
            false,
        );

        $copy = $recorded->withChanges($changes);

        self::assertSame(
            [
                $outcome,
                $changes,
                1.5,
                false,
            ],
            [
                $copy->outcome,
                $copy->changes,
                $copy->delaySeconds,
                $copy->stored,
            ],
        );
    }

    public function test_a_copy_with_an_account_change_keeps_the_decision_and_carries_the_change(): void
    {
        $outcome = PasswordPolicyOutcome::allow();
        $change = $this->lockoutEnded();

        $copy = (new RecordedOutcome(
            $outcome,
            OperationalChanges::none(),
            1.5,
        ))->withAccountChange($change);

        self::assertSame(
            [
                $outcome,
                1.5,
                true,
                $change,
            ],
            [
                $copy->outcome,
                $copy->delaySeconds,
                $copy->stored,
                $copy->accountChange,
            ],
        );
    }

    public function test_a_copy_with_other_changes_keeps_its_account_change(): void
    {
        $change = $this->lockoutEnded();

        $copy = (new RecordedOutcome(
            PasswordPolicyOutcome::allow(),
            OperationalChanges::none(),
        ))->withAccountChange($change)->withChanges(OperationalChanges::none());

        self::assertSame(
            $change,
            $copy->accountChange,
        );
    }

    public function test_an_unstored_copy_carries_no_account_change(): void
    {
        $unstored = (new RecordedOutcome(
            PasswordPolicyOutcome::allow(),
            OperationalChanges::none(),
        ))->withAccountChange($this->lockoutEnded())->unstored();

        self::assertNull($unstored->accountChange);
    }

    private function lockoutEnded(): AccountStateChange
    {
        return new AccountStateChange(
            ['20260520100000Z'],
            [],
            AccountChangeReason::Failures,
            AccountChangeReason::Expired,
        );
    }
}
