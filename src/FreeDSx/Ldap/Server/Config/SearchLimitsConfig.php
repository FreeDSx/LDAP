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

namespace FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRules;
use FreeDSx\Ldap\Server\SearchLimits;

use function sprintf;

/**
 * The server-side caps on searches, and the per-identity rules that override them.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SearchLimitsConfig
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
        private SearchLimitRules $searchLimitRules = new SearchLimitRules(),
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
            self::assertNotNegative(
                $limit,
                $value,
            );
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
     * @param non-negative-int $maxSearchSize
     *
     * @throws InvalidArgumentException when the cap is negative
     */
    public function setMaxSearchSize(int $maxSearchSize): self
    {
        self::assertNotNegative(
            'maxSearchSize',
            $maxSearchSize,
        );
        $this->maxSearchSize = $maxSearchSize;

        return $this;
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
     * @param non-negative-int $maxSearchTimeLimit
     *
     * @throws InvalidArgumentException when the cap is negative
     */
    public function setMaxSearchTimeLimit(int $maxSearchTimeLimit): self
    {
        self::assertNotNegative(
            'maxSearchTimeLimit',
            $maxSearchTimeLimit,
        );
        $this->maxSearchTimeLimit = $maxSearchTimeLimit;

        return $this;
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
     * @param non-negative-int $maxSearchPageSize
     *
     * @throws InvalidArgumentException when the cap is negative
     */
    public function setMaxSearchPageSize(int $maxSearchPageSize): self
    {
        self::assertNotNegative(
            'maxSearchPageSize',
            $maxSearchPageSize,
        );
        $this->maxSearchPageSize = $maxSearchPageSize;

        return $this;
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
     * @param non-negative-int $maxSearchLookthrough
     *
     * @throws InvalidArgumentException when the cap is negative
     */
    public function setMaxSearchLookthrough(int $maxSearchLookthrough): self
    {
        self::assertNotNegative(
            'maxSearchLookthrough',
            $maxSearchLookthrough,
        );
        $this->maxSearchLookthrough = $maxSearchLookthrough;

        return $this;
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
     * @param non-negative-int $maxSearchPagedLookthrough
     *
     * @throws InvalidArgumentException when the cap is negative
     */
    public function setMaxSearchPagedLookthrough(int $maxSearchPagedLookthrough): self
    {
        self::assertNotNegative(
            'maxSearchPagedLookthrough',
            $maxSearchPagedLookthrough,
        );
        $this->maxSearchPagedLookthrough = $maxSearchPagedLookthrough;

        return $this;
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
     * @param non-negative-int $maxSearchVlvLookthrough
     *
     * @throws InvalidArgumentException when the cap is negative
     */
    public function setMaxSearchVlvLookthrough(int $maxSearchVlvLookthrough): self
    {
        self::assertNotNegative(
            'maxSearchVlvLookthrough',
            $maxSearchVlvLookthrough,
        );
        $this->maxSearchVlvLookthrough = $maxSearchVlvLookthrough;

        return $this;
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
     * @param non-negative-int $maxPagingSessions
     *
     * @throws InvalidArgumentException when the cap is negative
     */
    public function setMaxPagingSessions(int $maxPagingSessions): self
    {
        self::assertNotNegative(
            'maxPagingSessions',
            $maxPagingSessions,
        );
        $this->maxPagingSessions = $maxPagingSessions;

        return $this;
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
     * @param non-negative-int|null $maxLinkedValues
     *
     * @throws InvalidArgumentException when the cap is negative
     */
    public function setMaxLinkedValues(?int $maxLinkedValues): self
    {
        self::assertNotNegative(
            'maxLinkedValues',
            $maxLinkedValues,
        );
        $this->maxLinkedValues = $maxLinkedValues;

        return $this;
    }

    /**
     * Per-identity rules, evaluated in order, that override the caps above for the identities they match.
     */
    public function getSearchLimitRules(): SearchLimitRules
    {
        return $this->searchLimitRules;
    }

    public function setSearchLimitRules(SearchLimitRules $searchLimitRules): self
    {
        $this->searchLimitRules = $searchLimitRules;

        return $this;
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

    /**
     * @throws InvalidArgumentException when the cap is negative
     */
    private static function assertNotNegative(
        string $limit,
        ?int $value,
    ): void {
        if ($value === null || $value >= 0) {
            return;
        }

        throw new InvalidArgumentException(sprintf(
            'The search limit "%s" cannot be negative.',
            $limit,
        ));
    }
}
