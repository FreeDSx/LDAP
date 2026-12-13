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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Rules;

use DateTimeImmutable;

/**
 * Rules governing account lockout from failed binds (draft-behera-10 §5.2.9-5.2.10, §5.2.17-5.2.18).
 *
 * @api
 */
final readonly class PasswordLockoutRules
{
    /**
     * @param int<0, max>|null $duration
     * @param int<0, max>|null $maxFailure
     * @param int<0, max>|null $failureCountInterval
     * @param int<0, max>|null $maxRecordedFailure Failure timestamps kept, which lockout alone does not bound.
     * @param int<0, max>|null $minDelay
     * @param int<0, max>|null $maxDelay
     */
    public function __construct(
        public ?bool $enabled = null,
        public ?int $duration = null,
        public ?int $maxFailure = null,
        public ?int $failureCountInterval = null,
        public ?int $maxRecordedFailure = null,
        public ?int $minDelay = null,
        public ?int $maxDelay = null,
    ) {}

    /**
     * Whether a lock set at $lockedAt is still in force at $at, always true without a pwdLockoutDuration.
     */
    public function isLockInForce(
        DateTimeImmutable $lockedAt,
        DateTimeImmutable $at,
    ): bool {
        if ($this->duration === null || $this->duration === 0) {
            return true;
        }

        return ($at->getTimestamp() - $lockedAt->getTimestamp()) < $this->duration;
    }

    /**
     * Whether enough failures lock the account, which takes pwdLockout and a positive pwdMaxFailure.
     *
     * @phpstan-assert-if-true positive-int $this->maxFailure
     */
    public function locksOut(): bool
    {
        return $this->enabled === true
            && ($this->maxFailure ?? 0) > 0;
    }

    /**
     * Whether a failure delays the response, which takes both a positive pwdMinDelay and pwdMaxDelay.
     *
     * @phpstan-assert-if-true positive-int $this->minDelay
     * @phpstan-assert-if-true positive-int $this->maxDelay
     */
    public function delays(): bool
    {
        return ($this->minDelay ?? 0) > 0
            && ($this->maxDelay ?? 0) > 0;
    }

    /**
     * Whether a failure has any effect, either counting toward a lockout or delaying the response.
     */
    public function actsOnFailures(): bool
    {
        return $this->locksOut()
            || $this->delays();
    }
}
