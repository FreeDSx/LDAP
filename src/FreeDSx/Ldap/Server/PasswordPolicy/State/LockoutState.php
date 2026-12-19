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

namespace FreeDSx\Ldap\Server\PasswordPolicy\State;

use DateTimeImmutable;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\PasswordPolicyException;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;

/**
 * An account's lock and the failed binds counted toward it.
 *
 * @internal
 */
readonly class LockoutState
{
    /**
     * @param list<DateTimeImmutable> $failureTimes
     * @param list<string> $lockValues the lock's values exactly as stored
     */
    public function __construct(
        public ?DateTimeImmutable $lockedAt = null,
        public bool $permanentlyLocked = false,
        public array $failureTimes = [],
        public ?DateTimeImmutable $unlockedAt = null,
        public array $lockValues = [],
    ) {}

    /**
     * @throws PasswordPolicyException when a lock, unlock or failure time is not a GeneralizedTime.
     */
    public static function fromAttributes(StateAttributes $attributes): self
    {
        $lockValues = $attributes->values(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME);

        return new self(
            lockedAt: self::lockedAtOf(
                $lockValues,
                $attributes,
            ),
            permanentlyLocked: self::holdsPermanentLock($lockValues),
            failureTimes: $attributes->times(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
            unlockedAt: $attributes->time(PasswordPolicyOid::NAME_PWD_ACCOUNT_UNLOCKED_TIME),
            lockValues: $lockValues,
        );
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

    public function isLocked(): bool
    {
        return $this->lockedAt !== null
            || $this->permanentlyLocked;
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

    public function newestFailureTime(): ?DateTimeImmutable
    {
        $newest = null;

        foreach ($this->failureTimes as $time) {
            if ($newest === null || $time > $newest) {
                $newest = $time;
            }
        }

        return $newest;
    }

    /**
     * @param list<string> $lockValues
     * @throws PasswordPolicyException when the lock is not a GeneralizedTime.
     */
    private static function lockedAtOf(
        array $lockValues,
        StateAttributes $attributes,
    ): ?DateTimeImmutable {
        $raw = $lockValues[0] ?? null;

        if ($raw === null || self::isPermanentLockValue($raw)) {
            return null;
        }

        return $attributes->toTime(
            $raw,
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        );
    }

    /**
     * Any value counts, as a lenient schema lets an added value sit beside the single one the lock should hold.
     *
     * @param list<string> $lockValues
     */
    private static function holdsPermanentLock(array $lockValues): bool
    {
        foreach ($lockValues as $raw) {
            if (self::isPermanentLockValue($raw)) {
                return true;
            }
        }

        return false;
    }
}
