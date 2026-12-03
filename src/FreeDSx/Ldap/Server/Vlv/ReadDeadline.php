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

namespace FreeDSx\Ldap\Server\Vlv;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\SearchLimits;

use function ceil;

/**
 * The time every read of one VLV request must finish by.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ReadDeadline
{
    public function __construct(
        public ?float $at,
        private SearchLimits $limits,
        private ClockInterface $clock,
    ) {}

    /**
     * A deadline the time limit in seconds from now, or none when the limit is zero.
     */
    public static function after(
        int $timeLimit,
        SearchLimits $limits,
        ClockInterface $clock,
    ): self {
        return new self(
            $timeLimit > 0
                ? self::now($clock) + $timeLimit
                : null,
            $limits,
            $clock,
        );
    }

    /**
     * The limits for a read, given only the time left before the deadline.
     *
     * @throws OperationException
     */
    public function limitsLeft(): SearchLimits
    {
        if ($this->at === null) {
            return $this->limits;
        }
        $remaining = $this->at - self::now($this->clock);
        if ($remaining <= 0) {
            throw new OperationException(
                'Time limit exceeded.',
                ResultCode::TIME_LIMIT_EXCEEDED,
            );
        }

        return new SearchLimits(
            maxSearchTimeLimit: (int) ceil($remaining),
            maxSearchLookthrough: $this->limits->maxSearchLookthrough(),
            maxLinkedValues: $this->limits->maxLinkedValues(),
        );
    }

    private static function now(ClockInterface $clock): float
    {
        return (float) $clock->now()->format('U.u');
    }
}
