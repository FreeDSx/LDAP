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
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ChangeState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\LockoutState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\StateAttributes;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ValidityWindow;

/**
 * Immutable snapshot of a user entry's draft-behera password-policy operational attributes.
 */
final readonly class UserPasswordState
{
    /**
     * The operational attributes a state is read from.
     */
    public const ATTRIBUTES = [
        PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_UNLOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        PasswordPolicyOid::NAME_PWD_HISTORY,
        PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        PasswordPolicyOid::NAME_PWD_RESET,
        PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
        PasswordPolicyOid::NAME_PWD_START_TIME,
        PasswordPolicyOid::NAME_PWD_END_TIME,
        PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
        AttributeTypeOid::NAME_CREATE_TIMESTAMP,
    ];

    /**
     * The operational attributes a bind records.
     */
    public const RECORDED_BY_BIND = [
        PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
        PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
    ];

    public function __construct(
        public LockoutState $lockout = new LockoutState(),
        public ExpirationState $expiration = new ExpirationState(),
        public ChangeState $change = new ChangeState(),
        public ValidityWindow $validity = new ValidityWindow(),
        public ?Dn $policySubentry = null,
    ) {}

    /**
     * Unreadable state fails the operation rather than the session, and says nothing about the entry it came from.
     *
     * @throws OperationException when an operational attribute value other than a history value fails to parse.
     */
    public static function fromEntry(Entry $entry): self
    {
        $attributes = new StateAttributes($entry);

        try {
            return new self(
                lockout: LockoutState::fromAttributes($attributes),
                expiration: ExpirationState::fromAttributes($attributes),
                change: ChangeState::fromAttributes($attributes),
                validity: ValidityWindow::fromAttributes($attributes),
                policySubentry: $attributes->dn(PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY),
            );
        } catch (PasswordPolicyException $e) {
            throw new OperationException(
                'The password policy state could not be read.',
                ResultCode::OTHER,
                $e,
            );
        }
    }

    /**
     * The same state without its last successful bind.
     */
    public function withoutLastSuccess(): self
    {
        return $this->withExpiration($this->expiration->withLastSuccess(null));
    }

    /**
     * The same state with the later of its own last successful bind and the given one.
     */
    public function withLaterSuccess(?DateTimeImmutable $success): self
    {
        if ($success === null || self::isAtOrAfter($this->expiration->lastSuccess, $success)) {
            return $this;
        }

        return $this->withExpiration($this->expiration->withLastSuccess($success));
    }

    /**
     * True when $authoritative (the primary's replicated entry) supersedes this local volatile state so it can be
     * dropped, which holds when the entry:
     *
     *   - holds a different password than the one this state was recorded against, or
     *   - is permanently locked, or
     *   - holds every grace login and success this state still owes it, and had a lock in force at our newest failure,
     *     records a success at or after it, or records an unlock and every failure of ours after it (any lock, or an
     *     unlock at or after ours, when this state holds no failure).
     *
     * @param PasswordLockoutRules $lockout The entry's lockout rules, without which its lock never lapses.
     */
    public function isSupersededBy(
        self $authoritative,
        PasswordLockoutRules $lockout = new PasswordLockoutRules(),
    ): bool {
        // A state counts only against the password it was recorded under; a reset since then retires it.
        if (!self::isSameVersion($this->expiration->changedAt, $authoritative->expiration->changedAt)) {
            return true;
        }

        // Nothing owed could land: the primary drops whatever is forwarded for a permanently locked entry.
        if ($authoritative->lockout->permanentlyLocked) {
            return true;
        }

        if ($this->owesTo($authoritative)) {
            return false;
        }

        $newestFailure = $this->lockout->newestFailureTime();
        if ($newestFailure === null) {
            // With no local failures to weigh, drop unless a local lock is left to enforce.
            return $authoritative->lockout->isLocked()
                || !$this->lockout->isLocked()
                || $this->isLockLiftedBy($authoritative);
        }

        // The primary has every failure we hold once its lock was in force at our newest or a success followed it.
        return self::isLockedAt(
            $authoritative->lockout->lockedAt,
            $newestFailure,
            $lockout,
        ) || self::isAtOrAfter(
            $authoritative->expiration->lastSuccess,
            $newestFailure,
        ) || $this->isAccountedForByUnlock($authoritative);
    }

    /**
     * Whether two password versions, the pwdChangedTime values a state was recorded against, name the same password.
     */
    public static function isSameVersion(
        ?DateTimeImmutable $version,
        ?DateTimeImmutable $other,
    ): bool {
        if ($version === null || $other === null) {
            return $version === $other;
        }

        return $version->format('U.u') === $other->format('U.u');
    }

    /**
     * Merge two lists of policy times, keeping one of each instant.
     *
     * @param list<DateTimeImmutable> $times
     * @param list<DateTimeImmutable> $others
     * @return list<DateTimeImmutable>
     */
    public static function unionTimes(
        array $times,
        array $others,
    ): array {
        return array_values(self::byInstant([
            ...$times,
            ...$others,
        ]));
    }

    /**
     * The instants of $times that $others does not hold.
     *
     * @param list<DateTimeImmutable> $times
     * @param list<DateTimeImmutable> $others
     * @return list<DateTimeImmutable>
     */
    public static function timesWithout(
        array $times,
        array $others,
    ): array {
        return array_values(array_diff_key(
            self::byInstant($times),
            self::byInstant($others),
        ));
    }

    private function withExpiration(ExpirationState $expiration): self
    {
        return new self(
            lockout: $this->lockout,
            expiration: $expiration,
            change: $this->change,
            validity: $this->validity,
            policySubentry: $this->policySubentry,
        );
    }

    /**
     * Whether this state holds what the entry has yet to receive: a grace login it lacks, or a later success.
     */
    private function owesTo(self $authoritative): bool
    {
        $graceLoginsOwed = array_diff_key(
            self::byInstant($this->expiration->graceUseTimes),
            self::byInstant($authoritative->expiration->graceUseTimes),
        );

        if ($graceLoginsOwed !== []) {
            return true;
        }

        return $this->expiration->lastSuccess !== null
            && !self::isAtOrAfter(
                $authoritative->expiration->lastSuccess,
                $this->expiration->lastSuccess,
            );
    }

    /**
     * Whether the entry records an unlock and holds every failure of this state recorded after it.
     */
    private function isAccountedForByUnlock(self $authoritative): bool
    {
        $unlockedAt = $authoritative->lockout->unlockedAt;

        if ($unlockedAt === null) {
            return false;
        }

        $unheld = self::timesWithout(
            $this->lockout->failureTimes,
            $authoritative->lockout->failureTimes,
        );

        foreach ($unheld as $failure) {
            if ($failure > $unlockedAt) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether the entry records an unlock at or after this state's lock.
     */
    private function isLockLiftedBy(self $authoritative): bool
    {
        return $this->lockout->lockedAt !== null
            && self::isAtOrAfter(
                $authoritative->lockout->unlockedAt,
                $this->lockout->lockedAt,
            );
    }

    /**
     * @param list<DateTimeImmutable> $times
     * @return array<string, DateTimeImmutable>
     */
    private static function byInstant(array $times): array
    {
        $byInstant = [];

        foreach ($times as $time) {
            $byInstant[GeneralizedTime::formatWithFraction($time)] = $time;
        }

        return $byInstant;
    }

    private static function isAtOrAfter(
        ?DateTimeImmutable $candidate,
        DateTimeImmutable $threshold,
    ): bool {
        return $candidate !== null
            && $candidate >= $threshold;
    }

    private static function isLockedAt(
        ?DateTimeImmutable $lockedAt,
        DateTimeImmutable $instant,
        PasswordLockoutRules $lockout,
    ): bool {
        return $lockedAt !== null
            && $lockout->isLockInForce(
                $lockedAt,
                $instant,
            );
    }
}
