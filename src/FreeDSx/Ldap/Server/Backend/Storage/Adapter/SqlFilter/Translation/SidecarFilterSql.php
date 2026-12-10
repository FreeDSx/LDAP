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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\Translation;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;

use function array_map;
use function count;
use function sprintf;

/**
 * Builds SQL filter results targeting the `entry_attribute_values` sidecar index.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SidecarFilterSql
{
    public const VALUE_ALIAS = 's.value_lower';

    public function __construct(
        private bool $readsValueSetsWhole,
        private ?int $namingContextId = null,
    ) {}

    /**
     * Returns a builder scoped to the naming context when the dialect reads value sets whole.
     */
    public function inContext(?int $namingContextId): self
    {
        if ($namingContextId === null || !$this->readsValueSetsWhole || $this->namingContextId === $namingContextId) {
            return $this;
        }

        return new self(
            $this->readsValueSetsWhole,
            $namingContextId,
        );
    }

    /**
     * Builds a sidecar presence result for a pre-validated lowercased attribute name.
     */
    public function presence(
        string $attribute,
        bool $isExact,
    ): SqlFilterResult {
        return new SqlFilterResult(
            $this->valueSet("s.attr_name_lower = '$attribute'"),
            [],
            isExact: $isExact,
            sidecarCondition: $this->sidecarCondition(
                $attribute,
                null,
            ),
        );
    }

    /**
     * Builds a sidecar value-condition result for a pre-validated lowercased attribute name.
     *
     * @param list<string> $params
     */
    public function value(
        string $attribute,
        string $innerCondition,
        array $params,
        bool $isExact,
    ): SqlFilterResult {
        return new SqlFilterResult(
            $this->valueSet("s.attr_name_lower = '$attribute' AND $innerCondition"),
            $params,
            isExact: $isExact,
            sidecarCondition: $this->sidecarCondition(
                $attribute,
                $innerCondition,
            ),
        );
    }

    /**
     * Builds a leaf selecting entries that hold any of the prepared values under one attribute.
     *
     * @param list<string> $values
     */
    public function valueList(
        string $attribute,
        array $values,
        bool $isExact,
    ): SqlFilterResult {
        $seekCondition = $this->sidecarCondition(
            $attribute,
            self::VALUE_ALIAS . ' = ?',
        );
        $condition = count($values) === 1
            ? self::VALUE_ALIAS . ' = ?'
            : sprintf(
                '%s IN (%s)',
                self::VALUE_ALIAS,
                SqlFilterUtility::markers(count($values)),
            );

        return new SqlFilterResult(
            $this->valueSet("s.attr_name_lower = '$attribute' AND $condition"),
            $values,
            isExact: $isExact,
            sidecarCondition: $this->sidecarCondition(
                $attribute,
                $condition,
            ),
            valuesOf: $attribute,
            sidecarSeeks: array_map(
                static fn(string $value): SidecarLeaf => new SidecarLeaf(
                    $seekCondition,
                    [$value],
                ),
                $values,
            ),
        );
    }

    private function valueSet(string $condition): string
    {
        // Inline the integer id because filter params also back leaf probes and OR merges.
        $namingContext = $this->namingContextId === null || !$this->readsValueSetsWhole
            ? ''
            : "s.naming_context_id = $this->namingContextId AND ";

        return <<<SQL
            entry_id IN (SELECT s.owner_entry_id FROM entry_attribute_values s
                WHERE $namingContext$condition)
            SQL;
    }

    private function sidecarCondition(
        string $attribute,
        ?string $inner,
    ): string {
        $condition = "s.attr_name_lower = '$attribute'";

        return $inner !== null
            ? "$condition AND $inner"
            : $condition;
    }
}
