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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\NoStatementPause;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Pause\StatementPauseInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SidecarLeaf;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterResult;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;

use function array_map;
use function count;
use function implode;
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
        private StatementPauseInterface $pause = new NoStatementPause(),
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
            $this->pause,
        );
    }

    /**
     * Builds a sidecar presence result for pre-validated lowercased attribute names.
     *
     * @param non-empty-list<string> $attributes
     */
    public function presence(
        array $attributes,
        bool $isExact,
    ): SqlFilterResult {
        $attrCondition = SqlFilterUtility::attributePredicate(
            's.attr_name_lower',
            $attributes,
        );

        return new SqlFilterResult(
            $this->valueSet($attrCondition),
            [],
            isExact: $isExact,
            sidecarCondition: $attrCondition,
        );
    }

    /**
     * Builds a sidecar value-condition result for pre-validated lowercased attribute names.
     *
     * @param non-empty-list<string> $attributes
     * @param list<string> $params
     */
    public function value(
        array $attributes,
        string $innerCondition,
        array $params,
        bool $isExact,
    ): SqlFilterResult {
        $condition = $this->sidecarCondition(
            $attributes,
            $innerCondition,
        );

        return new SqlFilterResult(
            $this->valueSet($condition),
            $params,
            isExact: $isExact,
            sidecarCondition: $condition,
        );
    }

    /**
     * Builds a leaf selecting entries that hold any of the prepared values under the attributes.
     *
     * @param non-empty-list<string> $attributes
     * @param list<string> $values
     */
    public function valueList(
        array $attributes,
        array $values,
        bool $isExact,
    ): SqlFilterResult {
        $seekCondition = $this->sidecarCondition(
            $attributes,
            self::VALUE_ALIAS . ' = ?',
        );
        $inner = count($values) === 1
            ? self::VALUE_ALIAS . ' = ?'
            : sprintf(
                '%s IN (%s)',
                self::VALUE_ALIAS,
                SqlFilterUtility::markers(count($values)),
            );
        $condition = $this->sidecarCondition(
            $attributes,
            $inner,
        );
        $sidecarSeeks = count($attributes) === 1
            ? array_map(
                static fn(string $value): SidecarLeaf => new SidecarLeaf(
                    $seekCondition,
                    [$value],
                ),
                $values,
            )
            : [];

        return new SqlFilterResult(
            $this->valueSet($condition),
            $values,
            isExact: $isExact,
            sidecarCondition: $condition,
            valuesOf: implode(
                ',',
                $attributes,
            ),
            sidecarSeeks: $sidecarSeeks,
        );
    }

    private function valueSet(string $condition): string
    {
        // Inline the integer id because filter params also back leaf probes and OR merges.
        $namingContext = $this->namingContextId === null || !$this->readsValueSetsWhole
            ? ''
            : "s.naming_context_id = $this->namingContextId AND ";

        $conditions = $this->pause->before($namingContext . $condition);

        return <<<SQL
            entry_id IN (SELECT s.owner_entry_id FROM entry_attribute_values s
                WHERE $conditions)
            SQL;
    }

    /**
     * @param non-empty-list<string> $attributes
     */
    private function sidecarCondition(
        array $attributes,
        string $inner,
    ): string {
        $attrCondition = SqlFilterUtility::attributePredicate(
            's.attr_name_lower',
            $attributes,
        );

        return "$attrCondition AND $inner";
    }
}
