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

use function array_map;
use function array_push;
use function array_sum;
use function in_array;

/**
 * How a translated filter's parts combine, as far as storage can count the rows each one matches.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class FilterShape
{
    /**
     * @param ?LeafRows $rows The rows a leaf matches, or null where storage cannot count them cheaply.
     * @param list<FilterShape> $parts
     * @param bool $isReadWhole Whether a leaf's set form reads each value or link that matches.
     */
    private function __construct(
        public FilterShapeKind $kind,
        public ?LeafRows $rows = null,
        public ?SidecarLeaf $driver = null,
        public array $parts = [],
        private bool $isReadWhole = false,
    ) {}

    /**
     * A sidecar leaf that an AND can also be driven from.
     */
    public static function sidecar(SidecarLeaf $leaf): self
    {
        return new self(
            FilterShapeKind::Leaf,
            $leaf->rows(),
            $leaf,
            isReadWhole: true,
        );
    }

    /**
     * A leaf whose rows are counted but never drive an AND.
     */
    public static function counted(LeafRows $rows): self
    {
        return new self(
            FilterShapeKind::Leaf,
            $rows,
            isReadWhole: true,
        );
    }

    /**
     * A leaf that reads each of its rows, too many for storage to count cheaply.
     */
    public static function uncounted(): self
    {
        return new self(
            FilterShapeKind::Leaf,
            isReadWhole: true,
        );
    }

    /**
     * A leaf whose matches storage cannot count cheaply.
     */
    public static function opaque(): self
    {
        return new self(FilterShapeKind::Leaf);
    }

    public static function nothing(): self
    {
        return new self(FilterShapeKind::Nothing);
    }

    public static function check(): self
    {
        return new self(FilterShapeKind::Check);
    }

    /**
     * @param list<FilterShape> $parts
     */
    public static function all(array $parts): self
    {
        return new self(
            FilterShapeKind::All,
            parts: $parts,
        );
    }

    /**
     * @param list<FilterShape> $parts
     */
    public static function any(array $parts): self
    {
        return new self(
            FilterShapeKind::Any,
            parts: $parts,
        );
    }

    public static function not(FilterShape $part): self
    {
        return new self(
            FilterShapeKind::Not,
            parts: [$part],
        );
    }

    /**
     * The same shape with each sidecar leaf counting only its rows in the naming context.
     */
    public function withinContext(int $namingContextId): self
    {
        if ($this->driver !== null) {
            return new self(
                $this->kind,
                $this->driver->rows($namingContextId),
                $this->driver,
                isReadWhole: $this->isReadWhole,
            );
        }

        if (!$this->isComposite()) {
            return $this;
        }

        return new self(
            $this->kind,
            parts: array_map(
                static fn(FilterShape $part): FilterShape => $part->withinContext($namingContextId),
                $this->parts,
            ),
        );
    }

    /**
     * Whether the shape combines parts rather than standing for a single leaf.
     */
    public function isComposite(): bool
    {
        return in_array(
            $this->kind,
            [
                FilterShapeKind::All,
                FilterShapeKind::Any,
                FilterShapeKind::Not,
            ],
            true,
        );
    }

    /**
     * Whether the set form reads every match of a leaf before it returns an entry, however few are wanted.
     */
    public function readsWholeSets(): bool
    {
        foreach ($this->parts as $part) {
            if ($part->readsWholeSets()) {
                return true;
            }
        }

        return $this->isReadWhole;
    }

    /**
     * The leaves a check of the shape tests on most entries: one, plus each leaf under a NOT or an OR.
     */
    public function testsPerEntry(): int
    {
        return 1 + $this->leavesTestedOnMostEntries(false);
    }

    /**
     * The leaves the shape holds, counting an OR merged into one value list once.
     */
    public function leafCount(): int
    {
        return match ($this->kind) {
            FilterShapeKind::Nothing => 0,
            FilterShapeKind::Leaf,
            FilterShapeKind::Check => 1,
            default => array_sum(array_map(
                static fn(FilterShape $part): int => $part->leafCount(),
                $this->parts,
            )),
        };
    }

    /**
     * The leaves whose sets reading the shape builds, leaving out per-row checks and parts that match nothing.
     *
     * @return list<FilterShape>
     */
    public function sets(): array
    {
        if ($this->kind === FilterShapeKind::Leaf) {
            return [$this];
        }
        $sets = [];

        foreach ($this->parts as $part) {
            array_push(
                $sets,
                ...$part->sets(),
            );
        }

        return $sets;
    }

    /**
     * The sets of sidecar leaves an AND can be driven from, each set read together.
     *
     * @return list<non-empty-list<SidecarLeaf>>
     */
    public function drivers(): array
    {
        if ($this->kind !== FilterShapeKind::All) {
            return [];
        }
        $drivers = [];

        foreach ($this->parts as $part) {
            array_push(
                $drivers,
                ...$part->driversWithinAll(),
            );
        }

        return $drivers;
    }

    /**
     * An AND stops at its first false arm, while a NOT and every arm of an OR are tested on each entry reaching them.
     */
    private function leavesTestedOnMostEntries(bool $underNotOrAny): int
    {
        if (!$this->isComposite()) {
            return $underNotOrAny && $this->kind !== FilterShapeKind::Nothing ? 1 : 0;
        }
        $within = $underNotOrAny || $this->kind !== FilterShapeKind::All;
        $count = 0;

        foreach ($this->parts as $part) {
            $count += $part->leavesTestedOnMostEntries($within);
        }

        return $count;
    }

    /**
     * @return list<non-empty-list<SidecarLeaf>>
     */
    private function driversWithinAll(): array
    {
        return match ($this->kind) {
            FilterShapeKind::Leaf => $this->driver === null
                ? []
                : [[$this->driver]],
            FilterShapeKind::All => $this->drivers(),
            FilterShapeKind::Any => $this->armsAsDriver(),
            default => [],
        };
    }

    /**
     * An OR of sidecar leaves alone, read together as one driver.
     *
     * @return list<non-empty-list<SidecarLeaf>>
     */
    private function armsAsDriver(): array
    {
        $arms = $this->arms();

        return $arms === []
            ? []
            : [$arms];
    }

    /**
     * The sidecar leaves of an OR and the ORs nested in it, or none when any part is something else.
     *
     * @return list<SidecarLeaf>
     */
    private function arms(): array
    {
        $arms = [];

        foreach ($this->parts as $part) {
            $leaves = $part->armLeaves();

            if ($leaves === []) {
                return [];
            }
            array_push(
                $arms,
                ...$leaves,
            );
        }

        return $arms;
    }

    /**
     * The sidecar leaves this part adds to an OR's arms, or none when it is something else.
     *
     * @return list<SidecarLeaf>
     */
    private function armLeaves(): array
    {
        return match (true) {
            $this->driver !== null => [$this->driver],
            $this->kind === FilterShapeKind::Any => $this->arms(),
            default => [],
        };
    }
}
