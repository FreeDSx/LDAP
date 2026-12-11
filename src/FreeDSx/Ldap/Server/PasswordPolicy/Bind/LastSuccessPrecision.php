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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Bind;

use DateTimeImmutable;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;

/**
 * How far behind a successful bind the stored pwdLastSuccess may be left, sparing frequent binds a write each.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class LastSuccessPrecision
{
    /**
     * @param int<0, max> $seconds
     */
    public function __construct(private int $seconds) {}

    /**
     * Whether the stored success is recent enough to stand for this one under the policy.
     */
    public function covers(
        ?DateTimeImmutable $stored,
        DateTimeImmutable $success,
        PasswordPolicy $policy,
    ): bool {
        if ($stored === null || $stored > $success) {
            return false;
        }

        return $success->getTimestamp() - $stored->getTimestamp() < $this->secondsUnder($policy);
    }

    /**
     * Capped at a tenth of pwdMaxIdle.
     */
    private function secondsUnder(PasswordPolicy $policy): int
    {
        $maxIdle = $policy->expiration->maxIdle ?? 0;

        if ($maxIdle === 0) {
            return $this->seconds;
        }

        return min(
            $this->seconds,
            intdiv(
                $maxIdle,
                10,
            ),
        );
    }
}
