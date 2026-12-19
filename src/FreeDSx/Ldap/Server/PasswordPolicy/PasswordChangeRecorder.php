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
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;

/**
 * Records an accepted password change against the account, clearing the state the old password carried.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordChangeRecorder
{
    public function __construct(private ClockInterface $clock) {}

    /**
     * Stamp pwdChangedTime, rotate pwdHistory, set/clear pwdReset, and clear pwdFailureTime / pwdAccountLockedTime /
     * pwdGraceUseTime.
     *
     * @param list<string> $replacedPasswords stored values the entry held before this change, empty when it held none
     */
    public function record(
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

        return OperationalChanges::of(
            ...$changes,
            ...$this->clearedStateResets($state),
        );
    }

    /**
     * Rotates removed passwords into pwdHistory, leaving the rest of the account's state as it was.
     *
     * @param list<string> $removedPasswords stored values the entry held before the removal
     */
    public function recordRemoval(
        array $removedPasswords,
        UserPasswordState $state,
        PasswordPolicy $policy,
    ): OperationalChanges {
        if ($removedPasswords === []) {
            return OperationalChanges::none();
        }

        $historyChange = $this->buildHistoryChange(
            $removedPasswords,
            $state,
            $policy,
            $this->clock->now(),
        );

        return $historyChange === null
            ? OperationalChanges::none()
            : OperationalChanges::of($historyChange);
    }

    /**
     * The failures, lockout and grace logins the old password carried, all cleared by the change, though never a disable.
     *
     * @return list<Change>
     */
    private function clearedStateResets(UserPasswordState $state): array
    {
        $resets = [];

        if ($state->lockout->failureTimes !== []) {
            $resets[] = Change::reset(PasswordPolicyOid::NAME_PWD_FAILURE_TIME);
        }
        // Only the lockout values read are removed, keeping a disable whenever it was written.
        $lockout = array_values(array_filter(
            $state->lockout->lockValues,
            static fn(string $value): bool => !LockoutState::isPermanentLockValue($value),
        ));

        if ($lockout !== []) {
            $resets[] = Change::delete(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                ...$lockout,
            );
        }
        if ($state->expiration->graceUseTimes !== []) {
            $resets[] = Change::reset(PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME);
        }

        return $resets;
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
        if ($state->change->mustChange) {
            return Change::reset(PasswordPolicyOid::NAME_PWD_RESET);
        }

        return null;
    }

    /**
     * The pwdHistory change, or null when the policy keeps no history.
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

        return Change::replace(
            PasswordPolicyOid::NAME_PWD_HISTORY,
            ...array_map(
                static fn(HistoryEntry $entry): string => $entry->encode(),
                $this->retainedHistory(
                    $replacedPasswords,
                    $state,
                    $depth,
                    $now,
                ),
            ),
        );
    }

    /**
     * draft-behera-11 §8.2.7 retains the password being replaced, not the one being set, so the window holds
     * pwdInHistory superseded values alongside the current one.
     *
     * @param list<string> $replacedPasswords
     * @return list<HistoryEntry>
     */
    private function retainedHistory(
        array $replacedPasswords,
        UserPasswordState $state,
        int $depth,
        DateTimeImmutable $now,
    ): array {
        $newest = array_map(
            static fn(string $hash): HistoryEntry => HistoryEntry::forStoredPassword(
                $now,
                $hash,
            ),
            $replacedPasswords,
        );

        return array_slice(
            [...$newest, ...$state->change->history],
            0,
            $depth,
        );
    }
}
