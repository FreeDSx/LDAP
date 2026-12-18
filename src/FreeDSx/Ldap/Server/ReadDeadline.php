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

namespace FreeDSx\Ldap\Server;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;

use function ceil;

/**
 * The time every read of one request must finish by.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReadDeadline
{
    public function __construct(
        public ?float $at,
        private ClockInterface $clock,
    ) {}

    /**
     * A deadline the time limit in seconds from now, or none when the limit is zero.
     */
    public static function after(
        int $timeLimit,
        ClockInterface $clock,
    ): self {
        return new self(
            $timeLimit > 0
                ? self::now($clock) + $timeLimit
                : null,
            $clock,
        );
    }

    /**
     * @throws OperationException
     */
    public function assertNotPassed(): void
    {
        if ($this->at === null) {
            return;
        }

        $this->remainingBefore($this->at);
    }

    /**
     * The reader's own limits for a read, given only the time left before the deadline.
     *
     * @throws OperationException
     */
    public function limitsLeft(SearchLimits $within): SearchLimits
    {
        if ($this->at === null) {
            return $within;
        }

        return new SearchLimits(
            maxSearchTimeLimit: (int) ceil($this->remainingBefore($this->at)),
            maxSearchLookthrough: $within->maxSearchLookthrough(),
            maxLinkedValues: $within->maxLinkedValues(),
        );
    }

    /**
     * @throws OperationException
     */
    private function remainingBefore(float $at): float
    {
        $remaining = $at - self::now($this->clock);

        if ($remaining <= 0) {
            throw new OperationException(
                'Time limit exceeded.',
                ResultCode::TIME_LIMIT_EXCEEDED,
            );
        }

        return $remaining;
    }

    private static function now(ClockInterface $clock): float
    {
        return (float) $clock->now()->format('U.u');
    }
}
