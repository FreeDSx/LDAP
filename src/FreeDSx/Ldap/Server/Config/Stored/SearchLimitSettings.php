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
use FreeDSx\Ldap\Server\Config\Stored\Limit\SearchLimitRule;
use FreeDSx\Ldap\Server\Config\Stored\Limit\StoredSearchLimitRule;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleName;
use FreeDSx\Ldap\Server\SearchLimits;

use function array_map;
use function usort;

/**
 * The server-wide caps on searches, each one left out keeping its default, and the rules that override them.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SearchLimitSettings
{
    /**
     * @var list<StoredSearchLimitRule>
     */
    private array $rules;

    /**
     * @param non-negative-int $maxSearchSize
     * @param non-negative-int $maxSearchTimeLimit
     * @param non-negative-int $maxSearchPageSize
     * @param non-negative-int $maxSearchLookthrough
     * @param non-negative-int $maxSearchPagedLookthrough
     * @param non-negative-int $maxSearchVlvLookthrough
     * @param non-negative-int $maxPagingSessions
     * @param non-negative-int|null $maxLinkedValues
     * @param list<SearchLimitRule> $rules
     *
     * @throws InvalidArgumentException when a cap is negative, or a rule is unusable or shares a name
     */
    public function __construct(
        private readonly int $maxSearchSize = 1000,
        private readonly int $maxSearchTimeLimit = 120,
        private readonly int $maxSearchPageSize = 1000,
        private readonly int $maxSearchLookthrough = 5000,
        private readonly int $maxSearchPagedLookthrough = 0,
        private readonly int $maxSearchVlvLookthrough = 0,
        private readonly int $maxPagingSessions = 25,
        private readonly ?int $maxLinkedValues = null,
        array $rules = [],
    ) {
        $this->toSearchLimits()
            ->assertNotNegative();

        $this->rules = self::inOrder(...array_map(
            static fn(SearchLimitRule $rule): StoredSearchLimitRule => $rule->toStored(),
            $rules,
        ));
        RuleName::assertDistinct(
            ConfigDn::Limits,
            ...array_map(
                static fn(StoredSearchLimitRule $rule): string => $rule->name,
                $this->rules,
            ),
        );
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
     * The rules in the order they are evaluated.
     *
     * @internal
     *
     * @return list<StoredSearchLimitRule>
     */
    public function getRules(): array
    {
        return $this->rules;
    }

    /**
     * The same caps with the rules the directory stores.
     *
     * @internal
     */
    public function withRules(StoredSearchLimitRule ...$rules): self
    {
        $settings = clone $this;
        $settings->rules = self::inOrder(...$rules);

        return $settings;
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
     * @return list<StoredSearchLimitRule>
     */
    private static function inOrder(StoredSearchLimitRule ...$rules): array
    {
        usort(
            $rules,
            StoredSearchLimitRule::compare(...),
        );

        return $rules;
    }
}
