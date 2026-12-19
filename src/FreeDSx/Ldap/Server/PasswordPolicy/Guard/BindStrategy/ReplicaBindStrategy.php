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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Guard\BindStrategy;

use DateTimeImmutable;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountChangeReason;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountState;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateChange;
use FreeDSx\Ldap\Server\PasswordPolicy\Account\AccountStateEvaluator;
use FreeDSx\Ldap\Server\PasswordPolicy\Attempt\PasswordBindAttempt;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\RecordedOutcome;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ForwardedStateMerger;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordState;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ChangeState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\PolicyInstants;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Evaluates the worst of the replicated entry state and the replica-local bind state, and records failures/successes
 * to the replica-local store on a read-only replica.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ReplicaBindStrategy implements PasswordPolicyBindStrategyInterface
{
    public function __construct(
        private AccountStateEvaluator $accountStates,
        private ForwardedStateMerger $merger,
        private ReplicaPasswordStateStoreInterface $store,
        private ReadBackendInterface $backend,
        private ClockInterface $clock,
    ) {}

    /**
     * The highest-ranked of the primary's entry state (validity, idle, lock) and the replica-local failure lock.
     */
    public function accountState(PasswordBindAttempt $attempt): AccountState
    {
        // A disable outranks any local state.
        if ($this->accountStates->lockStateOf($attempt->state, $attempt->policy) === AccountState::Disabled) {
            return AccountState::Disabled;
        }

        // Local state is read before the entry: applying a replicated entry drops the state it supersedes.
        $local = $this->store->load($attempt->uuid);
        $current = $this->currentState($attempt);
        // A success this replica recorded counts toward idleness before the primary has it.
        $localSuccess = $this->localSuccess(
            $attempt,
            $local,
            $current,
        );

        return AccountState::first(
            $this->accountStates->stateOf(
                $attempt->state->withLaterSuccess($localSuccess),
                $attempt->policy,
            ),
            $this->localLockState(
                $attempt,
                $local,
                $current,
            ),
            $current === null
                ? AccountState::Active
                : $this->accountStates->stateOf(
                    $current->withLaterSuccess($localSuccess),
                    $attempt->policy,
                ),
        );
    }

    public function record(
        PasswordBindAttempt $attempt,
        callable $decide,
    ): RecordedOutcome {
        $current = $this->currentState($attempt);
        $recorded = $this->recordLocally(
            $attempt,
            $current,
            $decide,
        );

        // The bind is decided without the local state when the entry is gone or the write was dropped.
        return $recorded ?? $decide($this->combine(
            $current ?? $attempt->state,
            new UserPasswordState(),
            $attempt->policy,
        ))->unstored();
    }

    /**
     * The replica-local failure lock, counted only when recorded against the password the entry holds now.
     */
    private function localLockState(
        PasswordBindAttempt $attempt,
        ReplicaPasswordState $local,
        ?UserPasswordState $current,
    ): AccountState {
        if (!$local->isRecordedAgainst(self::versionOf($current, $attempt))) {
            return AccountState::Active;
        }

        return $this->accountStates->lockStateOf(
            $local->toUserPasswordState($attempt->dn),
            $attempt->policy,
        );
    }

    /**
     * This replica's own last successful bind, counted only when recorded against the password the entry holds now.
     */
    private function localSuccess(
        PasswordBindAttempt $attempt,
        ReplicaPasswordState $local,
        ?UserPasswordState $current,
    ): ?DateTimeImmutable {
        if (!$local->isRecordedAgainst(self::versionOf($current, $attempt))) {
            return null;
        }

        return $local->toUserPasswordState($attempt->dn)->expiration->lastSuccess;
    }

    /**
     * Decide and store the bind under the local state's lock, or null when the entry is gone or its local state
     * belongs to a newer password.
     *
     * @param callable(UserPasswordState): RecordedOutcome $decide
     */
    private function recordLocally(
        PasswordBindAttempt $attempt,
        ?UserPasswordState $current,
        callable $decide,
    ): ?RecordedOutcome {
        $recorded = null;

        $merged = $this->store->atomicMutate(
            $attempt->uuid,
            self::versionOf(
                $current,
                $attempt,
            ),
            function (ReplicaPasswordState $local) use ($attempt, $current, $decide, &$recorded): OperationalChanges {
                $recorded = $this->recordAgainst(
                    $attempt,
                    $current,
                    $decide,
                    $local,
                );

                return $recorded->changes;
            },
        );

        // A decision from an earlier attempt was rolled back with it.
        return $merged
            ? $recorded
            : null;
    }

    /**
     * Decide against the entry read after the local state, storing only this replica's own failures and grace logins.
     *
     * @param callable(UserPasswordState): RecordedOutcome $decide
     */
    private function recordAgainst(
        PasswordBindAttempt $attempt,
        ?UserPasswordState $current,
        callable $decide,
        ReplicaPasswordState $localState,
    ): RecordedOutcome {
        // The entry is read again after the local state, as pre-bind reads them.
        $entry = $this->currentState($attempt) ?? $current ?? $attempt->state;
        $local = $localState->toUserPasswordState($attempt->dn);
        $combined = $this->combine(
            $entry,
            $local,
            $attempt->policy,
        );
        $decided = $decide($combined);
        $own = self::ownChanges(
            $decided->changes,
            $entry,
            $local,
        );

        return $decided
            ->withChanges($own)
            ->withAccountChange(AccountStateChange::between(
                $local,
                $localState->withChanges($own)->toUserPasswordState($attempt->dn),
                AccountChangeReason::Failures,
                AccountChangeReason::forUnlockFrom($this->accountStates->lockStateOf(
                    $combined,
                    $attempt->policy,
                )),
            ));
    }

    /**
     * The changes without the failures and grace logins only the entry holds.
     */
    private static function ownChanges(
        OperationalChanges $changes,
        UserPasswordState $entry,
        UserPasswordState $local,
    ): OperationalChanges {
        return $changes
            ->withoutTimes(
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
                PolicyInstants::without(
                    $entry->lockout->failureTimes,
                    $local->lockout->failureTimes,
                ),
            )
            ->withoutTimes(
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
                PolicyInstants::without(
                    $entry->expiration->graceUseTimes,
                    $local->expiration->graceUseTimes,
                ),
            );
    }

    /**
     * The entry's policy state as it stands now, or null when the entry is gone.
     */
    private function currentState(PasswordBindAttempt $attempt): ?UserPasswordState
    {
        $entry = $this->backend->get(
            $attempt->dn,
            self::stateProjection(),
        );

        // Another entry now at the DN is not the one being bound; the bound one counts as gone.
        if ($entry === null || $entry->getUuid() !== strtolower($attempt->uuid)) {
            return null;
        }

        return UserPasswordState::fromEntry($entry);
    }

    /**
     * Only the policy state and identity, without the linked values a large group would otherwise load.
     */
    private static function stateProjection(): EntryProjection
    {
        return new EntryProjection(
            array_map(
                Attribute::normalizeName(...),
                [
                    ...UserPasswordState::ATTRIBUTES,
                    AttributeTypeOid::NAME_ENTRY_UUID,
                ],
            ),
            0,
        );
    }

    /**
     * The password the entry holds now, or the one the attempt read when the entry is gone.
     */
    private static function versionOf(
        ?UserPasswordState $current,
        PasswordBindAttempt $attempt,
    ): ?DateTimeImmutable {
        return $current === null
            ? $attempt->state->expiration->changedAt
            : $current->expiration->changedAt;
    }

    /**
     * The entry's state with this replica's lock and the failures and grace logins of both.
     */
    private function combine(
        UserPasswordState $entry,
        UserPasswordState $local,
        PasswordPolicy $policy,
    ): UserPasswordState {
        return new UserPasswordState(
            lockout: new LockoutState(
                lockedAt: $local->lockout->lockedAt,
                permanentlyLocked: $local->lockout->permanentlyLocked,
                // Failures count as the primary will hold them once it merges this replica's own.
                failureTimes: $this->merger->mergedFailures(
                    $this->withoutFutureSuccess($entry),
                    $policy,
                    $local,
                ),
            ),
            expiration: new ExpirationState(
                changedAt: $entry->expiration->changedAt,
                // The entry holds the grace logins a replicated change has retired from the local state.
                graceUseTimes: PolicyInstants::union(
                    $entry->expiration->graceUseTimes,
                    $local->expiration->graceUseTimes,
                ),
                lastSuccess: $this->lastSuccessOf(
                    $entry,
                    $local,
                ),
                createdAt: $entry->expiration->createdAt,
            ),
            change: new ChangeState(mustChange: $entry->change->mustChange),
            validity: $entry->validity,
            policySubentry: $entry->policySubentry,
        );
    }

    /**
     * The newer success of the two, or only the local one while the entry holds a lock or failures a success must clear.
     */
    private function lastSuccessOf(
        UserPasswordState $entry,
        UserPasswordState $local,
    ): ?DateTimeImmutable {
        // A stamp the entry's success covers would leave nothing to forward, and the primary would never clear them.
        if ($entry->lockout->isLocked() || $entry->lockout->failureTimes !== []) {
            return $local->expiration->lastSuccess;
        }

        return $this->withoutFutureSuccess($entry)
            ->withLaterSuccess($local->expiration->lastSuccess)
            ->expiration
            ->lastSuccess;
    }

    /**
     * The entry without a success this replica's clock has yet to reach, as a clock running ahead stamps one.
     */
    private function withoutFutureSuccess(UserPasswordState $entry): UserPasswordState
    {
        $lastSuccess = $entry->expiration->lastSuccess;

        return $lastSuccess !== null && $lastSuccess > $this->clock->now()
            ? $entry->withoutLastSuccess()
            : $entry;
    }
}
