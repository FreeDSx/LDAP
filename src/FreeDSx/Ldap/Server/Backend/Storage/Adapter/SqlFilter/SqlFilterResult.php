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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter;

/**
 * An immutable value object holding a translated SQL filter fragment and its bound parameters.
 *
 * @see FilterTranslatorInterface
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SqlFilterResult
{
    /**
     * Correlated `EXISTS` form referencing the outer `lc_dn` so an outer LIMIT can short-circuit, or null when none.
     */
    public readonly ?string $correlatedSql;

    /**
     * How the filter's parts combine, derived from $sidecarCondition for a leaf.
     */
    public readonly FilterShape $shape;

    /**
     * @param list<string> $params
     * @param ?string $sidecarCondition Single drivable leaf's sidecar WHERE body for the streaming fast path.
     * @param ?FilterShape $shape Explicit shape wherever it is not the one $sidecarCondition derives.
     * @param ?string $correlatedSql Explicit correlated form for composites; leaves derive it from $sidecarCondition.
     * @param ?string $valuesOf The attribute of a leaf matching on its params alone, which an OR merges by attribute.
     * @param list<SidecarLeaf> $sidecarSeeks Independent equality seeks that together cover the filter.
     * @param ?int $namingContextId The context the list it was translated for prunes to, or null when that list spans all.
     * @param bool $isBroad Whether it is known to match many entries.
     */
    public function __construct(
        public readonly string $sql,
        public readonly array $params,
        public readonly bool $isExact = true,
        public readonly ?string $sidecarCondition = null,
        ?FilterShape $shape = null,
        ?string $correlatedSql = null,
        public readonly ?string $valuesOf = null,
        public readonly array $sidecarSeeks = [],
        public readonly ?int $namingContextId = null,
        public readonly bool $isBroad = false,
    ) {
        $this->correlatedSql = $correlatedSql
            ?? ($sidecarCondition !== null ? self::correlatedLeaf($sidecarCondition) : null);
        $this->shape = $shape ?? ($sidecarCondition !== null
            ? FilterShape::sidecar(new SidecarLeaf(
                $sidecarCondition,
                $params,
            ))
            : FilterShape::opaque());
    }

    /**
     * The same filter, left for the evaluator to settle and for a negation to refuse.
     */
    public function inexact(): self
    {
        return $this->copiedWith(
            false,
            $this->namingContextId,
            $this->sidecarSeeks,
        );
    }

    /**
     * The same filter, recorded as translated for a list pruned to the naming context.
     */
    public function scopedTo(int $namingContextId): self
    {
        return $this->copiedWith(
            $this->isExact,
            $namingContextId,
            $this->sidecarSeeks,
        );
    }

    /**
     * The same predicate with its independent equality seeks disabled.
     */
    public function withoutSeeks(): self
    {
        return $this->copiedWith(
            $this->isExact,
            $this->namingContextId,
            [],
        );
    }

    /**
     * The same filter, recorded as one that matches many entries.
     */
    public function asBroad(): self
    {
        return $this->copiedWith(
            $this->isExact,
            $this->namingContextId,
            $this->sidecarSeeks,
            true,
        );
    }

    /**
     * The same filter checked only by its set form, leaving a sidecar leaf's cheap per-row form in place.
     */
    public function withoutCorrelated(): self
    {
        if ($this->sidecarCondition !== null) {
            return $this;
        }

        return new self(
            $this->sql,
            $this->params,
            isExact: $this->isExact,
            shape: $this->shape,
            valuesOf: $this->valuesOf,
            sidecarSeeks: $this->sidecarSeeks,
            namingContextId: $this->namingContextId,
        );
    }

    /**
     * Wraps a sidecar WHERE body as an `EXISTS` correlated to the outer entries row via the unqualified `entry_id`.
     */
    public static function correlatedLeaf(
        string $sidecarCondition,
        string $hint = '',
    ): string {
        return <<<SQL
            EXISTS (
                SELECT {$hint}1
                FROM entry_attribute_values s
                WHERE s.owner_entry_id = entry_id
                  AND $sidecarCondition)
            SQL;
    }

    /**
     * @param list<SidecarLeaf> $sidecarSeeks
     */
    private function copiedWith(
        bool $isExact,
        ?int $namingContextId,
        array $sidecarSeeks,
        bool $isBroad = false,
    ): self {
        return new self(
            $this->sql,
            $this->params,
            isExact: $isExact,
            sidecarCondition: $this->sidecarCondition,
            shape: $this->shape,
            correlatedSql: $this->correlatedSql,
            valuesOf: $this->valuesOf,
            sidecarSeeks: $sidecarSeeks,
            namingContextId: $namingContextId,
            isBroad: $isBroad || $this->isBroad,
        );
    }
}
