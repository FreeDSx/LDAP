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

namespace FreeDSx\Ldap\Server\PasswordPolicy;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Constraint\PasswordChangeConstraintChain;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\PasswordPolicyOutcome;

/**
 * Core decision / tracking engine for draft-behera-10 password policy.
 */
final readonly class PasswordPolicyEngine
{
    public function __construct(
        private ClockInterface $clock,
        private PasswordChangeConstraintChain $changeConstraints,
    ) {}

    /**
     * Evaluate a password change against the configured constraint chain.
     */
    public function evaluatePasswordChange(PasswordChangeAttempt $attempt): PasswordPolicyOutcome
    {
        return $this->changeConstraints->evaluate($attempt)
            ?? PasswordPolicyOutcome::allow();
    }

    /**
     * Stamp pwdChangedTime, rotate pwdHistory, set/clear pwdReset, and clear pwdFailureTime / pwdAccountLockedTime /
     * pwdGraceUseTime.
     *
     * @param list<string> $replacedPasswords stored values the entry held before this change, empty when it held none
     */
    public function recordPasswordChange(
        array $replacedPasswords,
        UserPasswordState $state,
        PasswordPolicy $policy,
        bool $isSelf = true,
    ): OperationalChanges {
        $now = $this->clock->now();

        // Sub-second precision keeps two changes within one second apart for a replica comparing password versions.
        $changes = [Change::replace(
            PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            GeneralizedTime::formatWithFraction($now),
        )];

        $historyChange = $this->buildHistoryChange(
            $replacedPasswords,
            $state,
            $policy,
            $now,
        );
        if ($historyChange !== null) {
            $changes[] = $historyChange;
        }

        $resetChange = $this->buildResetChange(
            $state,
            $policy,
            $isSelf,
        );
        if ($resetChange !== null) {
            $changes[] = $resetChange;
        }
        if ($state->failureTimes !== []) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_FAILURE_TIME);
        }
        if ($state->isLocked()) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);
        }
        if ($state->graceUseTimes !== []) {
            $changes[] = Change::reset(PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME);
        }

        return OperationalChanges::of(...$changes);
    }

    /**
     * An administrative reset under pwdMustChange sets pwdReset; otherwise a prior pwdReset is satisfied and cleared.
     */
    private function buildResetChange(
        UserPasswordState $state,
        PasswordPolicy $policy,
        bool $isSelf,
    ): ?Change {
        if (!$isSelf && $policy->change->mustChange === true) {
            return Change::replace(
                PasswordPolicyOid::NAME_PWD_RESET,
                'TRUE',
            );
        }
        if ($state->mustChange) {
            return Change::reset(PasswordPolicyOid::NAME_PWD_RESET);
        }

        return null;
    }

    /**
     * draft-behera-11 §8.2.7 retains the password being replaced, not the one being set, so the window holds
     * pwdInHistory superseded values alongside the current one.
     *
     * @param list<string> $replacedPasswords
     */
    private function buildHistoryChange(
        array $replacedPasswords,
        UserPasswordState $state,
        PasswordPolicy $policy,
        DateTimeImmutable $now,
    ): ?Change {
        $depth = $policy->quality->inHistory;
        if ($depth === null || $depth === 0) {
            return null;
        }

        $newest = array_map(
            static fn(string $hash): HistoryEntry => HistoryEntry::forStoredPassword(
                $now,
                $hash,
            ),
            $replacedPasswords,
        );
        $retained = array_slice(
            [...$newest, ...$state->history],
            0,
            $depth,
        );

        return Change::replace(
            PasswordPolicyOid::NAME_PWD_HISTORY,
            ...array_map(
                static fn(HistoryEntry $entry): string => $entry->encode(),
                $retained,
            ),
        );
    }
}
