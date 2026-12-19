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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Replica;

use DateTimeImmutable;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\State\ExpirationState;
use FreeDSx\Ldap\Server\PasswordPolicy\State\PolicyInstants;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Decides when the primary's replicated entry makes a replica's local password policy state safe to drop.
 *
 * @internal
 */
readonly class LocalStateSupersession
{
    /**
     * True when $authoritative (the primary's replicated entry) supersedes the local volatile state, which holds when
     * the entry:
     *
     *   - holds a different password than the one the local state was recorded against, or
     *   - is permanently locked, or
     *   - holds every grace login and success the local state still owes it, and had a lock in force at its newest
     *     failure, records a success at or after it, or records an unlock and every local failure after it (any lock,
     *     or an unlock at or after the local one, when the local state holds no failure).
     *
     * @param PasswordLockoutRules $lockout The entry's lockout rules, without which its lock never lapses.
     */
    public function isSuperseded(
        UserPasswordState $local,
        UserPasswordState $authoritative,
        PasswordLockoutRules $lockout = new PasswordLockoutRules(),
    ): bool {
        // A state counts only against the password it was recorded under; a reset since then retires it.
        if (!ExpirationState::isSameVersion($local->expiration->changedAt, $authoritative->expiration->changedAt)) {
            return true;
        }

        // Nothing owed could land: the primary drops whatever is forwarded for a permanently locked entry.
        if ($authoritative->lockout->permanentlyLocked) {
            return true;
        }

        if (self::owesTo($local, $authoritative)) {
            return false;
        }

        $newestFailure = $local->lockout->newestFailureTime();
        if ($newestFailure === null) {
            // With no local failures to weigh, drop unless a local lock is left to enforce.
            return $authoritative->lockout->isLocked()
                || !$local->lockout->isLocked()
                || self::isLockLiftedBy(
                    $local,
                    $authoritative,
                );
        }

        // The primary has every failure we hold once its lock was in force at our newest or a success followed it.
        return self::isLockedAt(
            $authoritative->lockout->lockedAt,
            $newestFailure,
            $lockout,
        ) || PolicyInstants::isAtOrAfter(
            $authoritative->expiration->lastSuccess,
            $newestFailure,
        ) || self::isAccountedForByUnlock(
            $local,
            $authoritative,
        );
    }

    /**
     * Whether the local state holds what the entry has yet to receive: a grace login it lacks, or a later success.
     */
    private static function owesTo(
        UserPasswordState $local,
        UserPasswordState $authoritative,
    ): bool {
        $graceLoginsOwed = PolicyInstants::without(
            $local->expiration->graceUseTimes,
            $authoritative->expiration->graceUseTimes,
        );

        if ($graceLoginsOwed !== []) {
            return true;
        }

        return $local->expiration->lastSuccess !== null
            && !PolicyInstants::isAtOrAfter(
                $authoritative->expiration->lastSuccess,
                $local->expiration->lastSuccess,
            );
    }

    /**
     * Whether the entry records an unlock and holds every local failure recorded after it.
     */
    private static function isAccountedForByUnlock(
        UserPasswordState $local,
        UserPasswordState $authoritative,
    ): bool {
        $unlockedAt = $authoritative->lockout->unlockedAt;

        if ($unlockedAt === null) {
            return false;
        }

        $unheld = PolicyInstants::without(
            $local->lockout->failureTimes,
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
     * Whether the entry records an unlock at or after the local lock.
     */
    private static function isLockLiftedBy(
        UserPasswordState $local,
        UserPasswordState $authoritative,
    ): bool {
        return $local->lockout->lockedAt !== null
            && PolicyInstants::isAtOrAfter(
                $authoritative->lockout->unlockedAt,
                $local->lockout->lockedAt,
            );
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
