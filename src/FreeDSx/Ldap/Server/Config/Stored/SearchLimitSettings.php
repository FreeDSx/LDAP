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

namespace FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\SearchLimits;

use function sprintf;

/**
 * The server-wide caps on searches, each one left out keeping its default.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SearchLimitSettings
{
    /**
     * @param non-negative-int $maxSearchSize
     * @param non-negative-int $maxSearchTimeLimit
     * @param non-negative-int $maxSearchPageSize
     * @param non-negative-int $maxSearchLookthrough
     * @param non-negative-int $maxSearchPagedLookthrough
     * @param non-negative-int $maxSearchVlvLookthrough
     * @param non-negative-int $maxPagingSessions
     * @param non-negative-int|null $maxLinkedValues
     *
     * @throws InvalidArgumentException when a cap is negative
     */
    public function __construct(
        private int $maxSearchSize = 1000,
        private int $maxSearchTimeLimit = 120,
        private int $maxSearchPageSize = 1000,
        private int $maxSearchLookthrough = 5000,
        private int $maxSearchPagedLookthrough = 0,
        private int $maxSearchVlvLookthrough = 0,
        private int $maxPagingSessions = 25,
        private ?int $maxLinkedValues = null,
    ) {
        $caps = [
            'maxSearchSize' => $maxSearchSize,
            'maxSearchTimeLimit' => $maxSearchTimeLimit,
            'maxSearchPageSize' => $maxSearchPageSize,
            'maxSearchLookthrough' => $maxSearchLookthrough,
            'maxSearchPagedLookthrough' => $maxSearchPagedLookthrough,
            'maxSearchVlvLookthrough' => $maxSearchVlvLookthrough,
            'maxPagingSessions' => $maxPagingSessions,
            'maxLinkedValues' => $maxLinkedValues,
        ];

        foreach ($caps as $limit => $value) {
            if ($value !== null && $value < 0) {
                throw new InvalidArgumentException(sprintf(
                    'The search limit "%s" cannot be negative.',
                    $limit,
                ));
            }
        }
    }

    /**
     * Maximum entries returned per search, where zero means no server-side limit.
     *
     * @return non-negative-int
     */
    public function getMaxSearchSize(): int
    {
        return $this->maxSearchSize;
    }

    /**
     * Maximum seconds a search may run, where zero means no server-side limit.
     *
     * @return non-negative-int
     */
    public function getMaxSearchTimeLimit(): int
    {
        return $this->maxSearchTimeLimit;
    }

    /**
     * Maximum entries per paged-search page, where zero means no server-side limit.
     *
     * @return non-negative-int
     */
    public function getMaxSearchPageSize(): int
    {
        return $this->maxSearchPageSize;
    }

    /**
     * Maximum entries examined per search before adminLimitExceeded, where zero disables the cap.
     *
     * @return non-negative-int
     */
    public function getMaxSearchLookthrough(): int
    {
        return $this->maxSearchLookthrough;
    }

    /**
     * Lookthrough cap for paged searches, where zero falls back to the regular lookthrough.
     *
     * @return non-negative-int
     */
    public function getMaxSearchPagedLookthrough(): int
    {
        return $this->maxSearchPagedLookthrough;
    }

    /**
     * Lookthrough cap for VLV searches, where zero falls back to the regular lookthrough.
     *
     * @return non-negative-int
     */
    public function getMaxSearchVlvLookthrough(): int
    {
        return $this->maxSearchVlvLookthrough;
    }

    /**
     * Paged searches a connection may leave unfinished before the least recent is discarded, where zero means no cap.
     *
     * @return non-negative-int
     */
    public function getMaxPagingSessions(): int
    {
        return $this->maxPagingSessions;
    }

    /**
     * Values of a linked attribute a read returns, where null keeps the default bound and zero removes it.
     *
     * @return non-negative-int|null
     */
    public function getMaxLinkedValues(): ?int
    {
        return $this->maxLinkedValues;
    }

    /**
     * The caps as the search path applies them, before any per-identity rule overrides them.
     */
    public function toSearchLimits(): SearchLimits
    {
        return new SearchLimits(
            maxSearchSize: $this->maxSearchSize,
            maxSearchTimeLimit: $this->maxSearchTimeLimit,
            maxSearchPageSize: $this->maxSearchPageSize,
            maxSearchLookthrough: $this->maxSearchLookthrough,
            maxSearchPagedLookthrough: $this->maxSearchPagedLookthrough,
            maxPagingSessions: $this->maxPagingSessions,
            maxLinkedValues: $this->maxLinkedValues,
            maxSearchVlvLookthrough: $this->maxSearchVlvLookthrough,
        );
    }
}
