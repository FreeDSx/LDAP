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
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;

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

    /**
     * @param list<DateTimeImmutable> $failureTimes
     * @param list<HistoryEntry> $history
     * @param list<DateTimeImmutable> $graceUseTimes
     * @param list<string> $lockValues the lock's values exactly as stored
     */
    public function __construct(
        public ?DateTimeImmutable $changedAt = null,
        public ?DateTimeImmutable $accountLockedAt = null,
        public bool $permanentlyLocked = false,
        public array $failureTimes = [],
        public array $history = [],
        public array $graceUseTimes = [],
        public bool $mustChange = false,
        public ?Dn $policySubentry = null,
        public ?DateTimeImmutable $startTime = null,
        public ?DateTimeImmutable $endTime = null,
        public ?DateTimeImmutable $lastSuccess = null,
        public int $unreadableHistoryValues = 0,
        public ?DateTimeImmutable $unlockedAt = null,
        public array $lockValues = [],
        public ?DateTimeImmutable $createdAt = null,
    ) {}

    /**
     * Unreadable state fails the operation rather than the session, and says nothing about the entry it came from.
     *
     * @throws OperationException when an operational attribute value other than a history value fails to parse.
     */
    public static function fromEntry(Entry $entry): self
    {
        try {
            return self::parse($entry);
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
        return $this->withLastSuccess(null);
    }

    /**
     * The same state with the later of its own last successful bind and the given one.
     */
    public function withLaterSuccess(?DateTimeImmutable $success): self
    {
        if ($success === null || self::isAtOrAfter($this->lastSuccess, $success)) {
            return $this;
        }

        return $this->withLastSuccess($success);
    }

    public function isLocked(): bool
    {
        return $this->accountLockedAt !== null
            || $this->permanentlyLocked;
    }

    /**
     * draft-behera-11 §7.2 needs pwdMustChange and pwdReset both true, so clearing the policy flag releases the entry.
     */
    public function mustChangeUnder(PasswordPolicy $policy): bool
    {
        return $this->mustChange
            && $policy->change->mustChange === true;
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
        if (!self::isSameVersion($this->changedAt, $authoritative->changedAt)) {
            return true;
        }

        // Nothing owed could land: the primary drops whatever is forwarded for a permanently locked entry.
        if ($authoritative->permanentlyLocked) {
            return true;
        }

        if ($this->owesTo($authoritative)) {
            return false;
        }

        $newestFailure = $this->newestFailureTime();
        if ($newestFailure === null) {
            // With no local failures to weigh, drop unless a local lock is left to enforce.
            return $authoritative->isLocked() || !$this->isLocked() || $this->isLockLiftedBy($authoritative);
        }

        // The primary has every failure we hold once its lock was in force at our newest or a success followed it.
        return self::isLockedAt(
            $authoritative->accountLockedAt,
            $newestFailure,
            $lockout,
        ) || self::isAtOrAfter(
            $authoritative->lastSuccess,
            $newestFailure,
        ) || $this->isAccountedForByUnlock($authoritative);
    }

    /**
     * Whether a pwdAccountLockedTime value names the permanent lock's instant, however it is spelled.
     */
    public static function isPermanentLockValue(string $value): bool
    {
        if ($value === PasswordPolicyOid::PERMANENT_LOCK_SENTINEL) {
            return true;
        }

        try {
            $instant = GeneralizedTime::parse($value);
        } catch (InvalidArgumentException) {
            return false;
        }
        $permanent = GeneralizedTime::parse(PasswordPolicyOid::PERMANENT_LOCK_SENTINEL);

        return $instant->format('U.u') === $permanent->format('U.u');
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

    /**
     * Count failures recorded at or after $threshold; used to honor pwdFailureCountInterval.
     *
     * @return int<0, max>
     */
    public function failureCountSince(DateTimeImmutable $threshold): int
    {
        $count = 0;

        foreach ($this->failureTimes as $time) {
            if ($time >= $threshold) {
                $count++;
            }
        }

        return $count;
    }

    /**
     * @throws PasswordPolicyException when an operational attribute value other than a history value fails to parse.
     */
    private static function parse(Entry $entry): self
    {
        $history = self::readHistory($entry);

        return new self(
            changedAt: self::readGeneralizedTime(
                $entry,
                PasswordPolicyOid::NAME_PWD_CHANGED_TIME,
            ),
            accountLockedAt: self::readLockedAt($entry),
            permanentlyLocked: self::isPermanentLockSentinel($entry),
            failureTimes: self::readGeneralizedTimeList(
                $entry,
                PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
            ),
            history: $history,
            graceUseTimes: self::readGeneralizedTimeList(
                $entry,
                PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
            ),
            mustChange: self::readBoolean(
                $entry,
                PasswordPolicyOid::NAME_PWD_RESET,
            ) ?? false,
            policySubentry: self::readDn(
                $entry,
                PasswordPolicyOid::NAME_PWD_POLICY_SUBENTRY,
            ),
            startTime: self::readGeneralizedTime(
                $entry,
                PasswordPolicyOid::NAME_PWD_START_TIME,
            ),
            endTime: self::readGeneralizedTime(
                $entry,
                PasswordPolicyOid::NAME_PWD_END_TIME,
            ),
            lastSuccess: self::readGeneralizedTime(
                $entry,
                PasswordPolicyOid::NAME_PWD_LAST_SUCCESS,
            ),
            unreadableHistoryValues: self::countHistoryValues($entry) - count($history),
            unlockedAt: self::readGeneralizedTime(
                $entry,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_UNLOCKED_TIME,
            ),
            lockValues: self::readValues(
                $entry,
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            ),
            createdAt: self::readCreatedAt($entry),
        );
    }

    private function withLastSuccess(?DateTimeImmutable $lastSuccess): self
    {
        return new self(
            changedAt: $this->changedAt,
            accountLockedAt: $this->accountLockedAt,
            permanentlyLocked: $this->permanentlyLocked,
            failureTimes: $this->failureTimes,
            history: $this->history,
            graceUseTimes: $this->graceUseTimes,
            mustChange: $this->mustChange,
            policySubentry: $this->policySubentry,
            startTime: $this->startTime,
            endTime: $this->endTime,
            lastSuccess: $lastSuccess,
            unreadableHistoryValues: $this->unreadableHistoryValues,
            unlockedAt: $this->unlockedAt,
            lockValues: $this->lockValues,
            createdAt: $this->createdAt,
        );
    }

    /**
     * Whether this state holds what the entry has yet to receive: a grace login it lacks, or a later success.
     */
    private function owesTo(self $authoritative): bool
    {
        $graceLoginsOwed = array_diff_key(
            self::byInstant($this->graceUseTimes),
            self::byInstant($authoritative->graceUseTimes),
        );

        if ($graceLoginsOwed !== []) {
            return true;
        }

        return $this->lastSuccess !== null
            && !self::isAtOrAfter(
                $authoritative->lastSuccess,
                $this->lastSuccess,
            );
    }

    /**
     * Whether the entry records an unlock and holds every failure of this state recorded after it.
     */
    private function isAccountedForByUnlock(self $authoritative): bool
    {
        $unlockedAt = $authoritative->unlockedAt;

        if ($unlockedAt === null) {
            return false;
        }

        $unheld = self::timesWithout(
            $this->failureTimes,
            $authoritative->failureTimes,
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
        return $this->accountLockedAt !== null
            && self::isAtOrAfter(
                $authoritative->unlockedAt,
                $this->accountLockedAt,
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

    private function newestFailureTime(): ?DateTimeImmutable
    {
        $newest = null;

        foreach ($this->failureTimes as $time) {
            if ($newest === null || $time > $newest) {
                $newest = $time;
            }
        }

        return $newest;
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

    private static function readLockedAt(Entry $entry): ?DateTimeImmutable
    {
        $raw = self::readValues(
            $entry,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        )[0] ?? null;

        if ($raw === null || self::isPermanentLockValue($raw)) {
            return null;
        }

        return self::parseGeneralizedTime(
            $raw,
            $entry,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        );
    }

    /**
     * Any value counts, as a lenient schema lets an added value sit beside the single one the lock should hold.
     */
    private static function isPermanentLockSentinel(Entry $entry): bool
    {
        $values = self::readValues(
            $entry,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        );

        foreach ($values as $raw) {
            if (self::isPermanentLockValue($raw)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Only the untagged attribute holds the state, as an attribute option names a separate attribute.
     *
     * @return list<string>
     */
    private static function readValues(
        Entry $entry,
        string $name,
    ): array {
        return array_values($entry->get(
            $name,
            true,
        )?->getValues() ?? []);
    }

    private static function readGeneralizedTime(
        Entry $entry,
        string $name,
    ): ?DateTimeImmutable {
        $raw = self::readValues(
            $entry,
            $name,
        )[0] ?? null;

        if ($raw === null) {
            return null;
        }

        return self::parseGeneralizedTime(
            $raw,
            $entry,
            $name,
        );
    }

    /**
     * An unparseable creation time counts as absent, as only an unvalidated write can store one.
     */
    private static function readCreatedAt(Entry $entry): ?DateTimeImmutable
    {
        $raw = self::readValues(
            $entry,
            AttributeTypeOid::NAME_CREATE_TIMESTAMP,
        )[0] ?? null;

        if ($raw === null) {
            return null;
        }

        try {
            return GeneralizedTime::parse($raw);
        } catch (InvalidArgumentException) {
            return null;
        }
    }

    /**
     * @return list<DateTimeImmutable>
     */
    private static function readGeneralizedTimeList(
        Entry $entry,
        string $name,
    ): array {
        return array_map(
            static fn(string $raw): DateTimeImmutable => self::parseGeneralizedTime(
                $raw,
                $entry,
                $name,
            ),
            self::readValues(
                $entry,
                $name,
            ),
        );
    }

    /**
     * A value that does not decode is left out, to be dropped by the next password change.
     *
     * @return list<HistoryEntry>
     */
    private static function readHistory(Entry $entry): array
    {
        $raws = self::readValues(
            $entry,
            PasswordPolicyOid::NAME_PWD_HISTORY,
        );
        $values = [];

        foreach ($raws as $raw) {
            try {
                $values[] = HistoryEntry::decode($raw);
            } catch (PasswordPolicyException) {
                continue;
            }
        }

        return $values;
    }

    private static function countHistoryValues(Entry $entry): int
    {
        return count(self::readValues(
            $entry,
            PasswordPolicyOid::NAME_PWD_HISTORY,
        ));
    }

    private static function readBoolean(
        Entry $entry,
        string $name,
    ): ?bool {
        $raw = self::readValues(
            $entry,
            $name,
        )[0] ?? null;

        if ($raw === null) {
            return null;
        }

        return match (strtoupper($raw)) {
            'TRUE' => true,
            'FALSE' => false,
            default => throw new PasswordPolicyException(sprintf(
                'Entry "%s" has a non-boolean value for %s.',
                $entry->getDn()->toString(),
                $name,
            )),
        };
    }

    private static function readDn(
        Entry $entry,
        string $name,
    ): ?Dn {
        $raw = self::readValues(
            $entry,
            $name,
        )[0] ?? null;

        if ($raw === null || $raw === '') {
            return null;
        }

        return new Dn($raw);
    }

    /**
     * @throws PasswordPolicyException
     */
    private static function parseGeneralizedTime(
        string $raw,
        Entry $entry,
        string $name,
    ): DateTimeImmutable {
        try {
            return GeneralizedTime::parse($raw);
        } catch (InvalidArgumentException $cause) {
            throw new PasswordPolicyException(
                sprintf(
                    'Entry "%s" has a non-GeneralizedTime value for %s.',
                    $entry->getDn()->toString(),
                    $name,
                ),
                previous: $cause,
            );
        }
    }
}
