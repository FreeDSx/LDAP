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

namespace Tests\Integration\FreeDSx\Ldap\Concern;

use function microtime;
use function usleep;

/**
 * Waits for what a server does on its own time.
 */
trait PollingTrait
{
    private const POLL_INTERVAL_US = 100_000;

    /**
     * @param callable(): bool $condition
     */
    protected function pollUntil(
        callable $condition,
        float $timeoutSeconds = 25.0,
    ): bool {
        return self::pollFor(
            $condition,
            static fn(bool $isMet): bool => $isMet,
            $timeoutSeconds,
        );
    }

    /**
     * Repeats the read until its result is accepted or the time is up.
     *
     * @template T
     *
     * @param callable(): T $read
     * @param callable(T): bool $isAccepted
     *
     * @return T
     */
    protected static function pollFor(
        callable $read,
        callable $isAccepted,
        float $timeoutSeconds = 15.0,
    ): mixed {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $result = $read();

            if ($isAccepted($result)) {
                return $result;
            }

            usleep(self::POLL_INTERVAL_US);
        } while (microtime(true) < $deadline);

        return $result;
    }
}
