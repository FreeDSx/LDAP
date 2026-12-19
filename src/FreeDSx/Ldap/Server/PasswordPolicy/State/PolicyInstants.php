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
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;

/**
 * Compares the lists of instants password policy state records, such as failure and grace login times.
 *
 * @internal
 */
class PolicyInstants
{
    /**
     * Merge two lists of policy times, keeping one of each instant.
     *
     * @param list<DateTimeImmutable> $times
     * @param list<DateTimeImmutable> $others
     * @return list<DateTimeImmutable>
     */
    public static function union(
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
    public static function without(
        array $times,
        array $others,
    ): array {
        return array_values(array_diff_key(
            self::byInstant($times),
            self::byInstant($others),
        ));
    }

    public static function isAtOrAfter(
        ?DateTimeImmutable $candidate,
        DateTimeImmutable $threshold,
    ): bool {
        return $candidate !== null
            && $candidate >= $threshold;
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
}
