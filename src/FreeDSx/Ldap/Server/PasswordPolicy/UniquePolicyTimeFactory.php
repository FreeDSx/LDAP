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
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;

/**
 * Stamps pwdFailureTime / pwdGraceUseTime values with real microseconds, unique for the entry as draft-behera password
 * policy recommends.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class UniquePolicyTimeFactory
{
    private function __construct(
        private ClockInterface $clock,
        private bool $afterNewest,
    ) {}

    /**
     * Stamps past the newest existing value when the clock has not passed it, for a server writing its own entries.
     */
    public static function afterNewest(ClockInterface $clock): self
    {
        return new self(
            $clock,
            true,
        );
    }

    /**
     * Stamps at the clock, for a replica whose entries other servers stamp as well.
     */
    public static function atClock(ClockInterface $clock): self
    {
        return new self(
            $clock,
            false,
        );
    }

    /**
     * The current time, or the next microsecond after it that none of $existing holds.
     *
     * @param list<DateTimeImmutable> $existing
     */
    public function next(array $existing): DateTimeImmutable
    {
        $taken = array_flip(array_map(
            GeneralizedTime::formatWithFraction(...),
            $existing,
        ));
        $stamp = $this->afterNewest
            ? self::pastNewest(
                $this->clock->now(),
                $existing,
            )
            : $this->clock->now();

        while (isset($taken[GeneralizedTime::formatWithFraction($stamp)])) {
            $stamp = $stamp->modify('+1 microsecond');
        }

        return $stamp;
    }

    /**
     * @param list<DateTimeImmutable> $existing
     */
    private static function pastNewest(
        DateTimeImmutable $now,
        array $existing,
    ): DateTimeImmutable {
        $stamp = $now;

        foreach ($existing as $time) {
            if ($time >= $stamp) {
                $stamp = $time->modify('+1 microsecond');
            }
        }

        return $stamp;
    }
}
