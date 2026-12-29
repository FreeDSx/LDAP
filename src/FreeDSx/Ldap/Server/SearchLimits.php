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

use FreeDSx\Ldap\Exception\InvalidArgumentException;

use function array_filter;
use function sprintf;

/**
 * Groups the server-side search limit caps. Null on any field leaves it unset, and zero means no limit.
 */
final readonly class SearchLimits
{
    public function __construct(
        private ?int $maxSearchSize = null,
        private ?int $maxSearchTimeLimit = null,
        private ?int $maxSearchPageSize = null,
        private ?int $maxSearchLookthrough = null,
        private ?int $maxSearchPagedLookthrough = null,
        private ?int $maxPagingSessions = null,
        private ?int $maxLinkedValues = null,
        private ?int $maxSearchVlvLookthrough = null,
    ) {}

    /**
     * These limits over the top of another set, for a per-identity rule that overrides only the caps it names.
     */
    public function mergedOver(self $default): self
    {
        return new self(
            maxSearchSize: $this->maxSearchSize ?? $default->maxSearchSize,
            maxSearchTimeLimit: $this->maxSearchTimeLimit ?? $default->maxSearchTimeLimit,
            maxSearchPageSize: $this->maxSearchPageSize ?? $default->maxSearchPageSize,
            maxSearchLookthrough: $this->maxSearchLookthrough ?? $default->maxSearchLookthrough,
            maxSearchPagedLookthrough: $this->maxSearchPagedLookthrough ?? $default->maxSearchPagedLookthrough,
            maxPagingSessions: $this->maxPagingSessions ?? $default->maxPagingSessions,
            maxLinkedValues: $this->maxLinkedValues ?? $default->maxLinkedValues,
            maxSearchVlvLookthrough: $this->maxSearchVlvLookthrough ?? $default->maxSearchVlvLookthrough,
        );
    }

    /**
     * The caps by name, without any left unset.
     *
     * @internal
     *
     * @return array<string, int>
     */
    public function caps(): array
    {
        return array_filter(
            [
                'maxSearchSize' => $this->maxSearchSize,
                'maxSearchTimeLimit' => $this->maxSearchTimeLimit,
                'maxSearchPageSize' => $this->maxSearchPageSize,
                'maxSearchLookthrough' => $this->maxSearchLookthrough,
                'maxSearchPagedLookthrough' => $this->maxSearchPagedLookthrough,
                'maxSearchVlvLookthrough' => $this->maxSearchVlvLookthrough,
                'maxPagingSessions' => $this->maxPagingSessions,
                'maxLinkedValues' => $this->maxLinkedValues,
            ],
            static fn(?int $cap): bool => $cap !== null,
        );
    }

    /**
     * @internal
     *
     * @throws InvalidArgumentException when a cap is negative
     */
    public function assertNotNegative(): void
    {
        foreach ($this->caps() as $name => $cap) {
            if ($cap < 0) {
                throw new InvalidArgumentException(sprintf(
                    'The search limit "%s" cannot be negative.',
                    $name,
                ));
            }
        }
    }

    /**
     * These limits for reading a VLV list in storage, whose own lookthrough replaces the regular one when set.
     */
    public function forVlvStorage(): self
    {
        return $this->withLookthrough(
            ($this->maxSearchVlvLookthrough ?? 0) > 0
                ? $this->maxSearchVlvLookthrough
                : $this->maxSearchLookthrough,
        );
    }

    /**
     * These limits for walking a VLV list, held to the stricter of its own and the regular lookthrough.
     */
    public function forVlvWalk(): self
    {
        $regular = $this->maxSearchLookthrough();
        $vlv = $this->maxSearchVlvLookthrough ?? 0;

        return $this->withLookthrough(match (true) {
            $vlv <= 0 => $regular,
            $regular <= 0 => $vlv,
            default => min(
                $regular,
                $vlv,
            ),
        });
    }

    public function maxSearchSize(): int
    {
        return $this->maxSearchSize ?? 0;
    }

    public function maxSearchTimeLimit(): int
    {
        return $this->maxSearchTimeLimit ?? 0;
    }

    public function maxSearchPageSize(): int
    {
        return $this->maxSearchPageSize ?? 0;
    }

    public function maxSearchLookthrough(): int
    {
        return $this->maxSearchLookthrough ?? 0;
    }

    public function maxPagingSessions(): ?int
    {
        return $this->maxPagingSessions;
    }

    /**
     * Values of a linked attribute returned per entry: null when unset, so the storage default applies, and zero for all.
     */
    public function maxLinkedValues(): ?int
    {
        return $this->maxLinkedValues;
    }

    /**
     * Effective lookthrough for paged searches: the paged limit when set, otherwise the regular lookthrough.
     */
    public function effectivePagedLookthrough(): int
    {
        return ($this->maxSearchPagedLookthrough ?? 0) > 0
            ? $this->maxSearchPagedLookthrough ?? 0
            : $this->maxSearchLookthrough();
    }

    private function withLookthrough(?int $maxSearchLookthrough): self
    {
        return new self(
            maxSearchSize: $this->maxSearchSize,
            maxSearchTimeLimit: $this->maxSearchTimeLimit,
            maxSearchPageSize: $this->maxSearchPageSize,
            maxSearchLookthrough: $maxSearchLookthrough,
            maxSearchPagedLookthrough: $this->maxSearchPagedLookthrough,
            maxPagingSessions: $this->maxPagingSessions,
            maxLinkedValues: $this->maxLinkedValues,
            maxSearchVlvLookthrough: $this->maxSearchVlvLookthrough,
        );
    }
}
