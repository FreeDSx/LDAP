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

namespace FreeDSx\Ldap\Server\Backend\Storage\Link;

use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

use function array_diff_key;
use function array_keys;
use function array_merge;
use function array_values;

/**
 * The linked values a write adds and removes, carried instead of the attribute it changes.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class LinkDelta
{
    /**
     * @var array<string, list<string>>
     */
    private array $added;

    /**
     * @var array<string, list<string>>
     */
    private array $removed;

    /**
     * @param array<string, list<string>> $added Values to link, keyed by attribute description.
     * @param array<string, list<string>> $removed Values to unlink, keyed the same way.
     */
    public function __construct(
        array $added = [],
        array $removed = [],
        private bool $untouched = false,
    ) {
        $this->added = self::keyed($added);
        $this->removed = self::keyed($removed);
    }

    /**
     * Leaves the stored links as they are, for a write whose entry was read without them.
     */
    public static function untouched(): self
    {
        return new self(untouched: true);
    }

    /**
     * What turns one set of linked values into another, leaving the stored links untouched when nothing differs.
     *
     * @param array<string, list<string>> $before Values keyed by normalized description.
     * @param array<string, list<string>> $after Values keyed the same way.
     */
    public static function between(
        array $before,
        array $after,
        LinkedAttributes $linked,
    ): self {
        $added = [];
        $removed = [];

        foreach (array_keys($before + $after) as $name) {
            if (($before[$name] ?? []) === ($after[$name] ?? [])) {
                continue;
            }
            $held = self::byTarget(
                $name,
                $before[$name] ?? [],
                $linked,
            );
            $wanted = self::byTarget(
                $name,
                $after[$name] ?? [],
                $linked,
            );

            $added[$name] = array_values(array_diff_key(
                $wanted,
                $held,
            ));
            $removed[$name] = array_values(array_diff_key(
                $held,
                $wanted,
            ));
        }
        $delta = new self(
            $added,
            $removed,
        );

        return $delta->isEmpty()
            ? self::untouched()
            : $delta;
    }

    /**
     * Whether the entry says nothing about its links, which a write storing one read without them does not.
     */
    public function isUntouched(): bool
    {
        return $this->untouched;
    }

    /**
     * Nothing to apply, which is what every write that changes no linked value carries.
     */
    public function isEmpty(): bool
    {
        return $this->added === [] && $this->removed === [];
    }

    /**
     * The normalized descriptions the delta touches, added or removed.
     *
     * @return list<string>
     */
    public function names(): array
    {
        return array_values(array_unique(array_merge(
            array_keys($this->added),
            array_keys($this->removed),
        )));
    }

    /**
     * @return list<string>
     */
    public function added(string $description): array
    {
        return $this->added[LinkDescription::normalized($description)] ?? [];
    }

    /**
     * @return list<string>
     */
    public function removed(string $description): array
    {
        return $this->removed[LinkDescription::normalized($description)] ?? [];
    }

    /**
     * @param array<string, list<string>> $values
     *
     * @return array<string, list<string>>
     */
    private static function keyed(array $values): array
    {
        $keyed = [];

        foreach ($values as $name => $attributeValues) {
            if ($attributeValues === []) {
                continue;
            }

            $keyed[LinkDescription::normalized($name)] = array_values($attributeValues);
        }

        return $keyed;
    }

    /**
     * Keyed by the entry each value names and the uid it carries, so two spellings of one link compare equal.
     *
     * @param list<string> $values
     *
     * @return array<string, string>
     */
    private static function byTarget(
        string $name,
        array $values,
        LinkedAttributes $linked,
    ): array {
        $keyed = [];

        foreach ($values as $value) {
            $keyed[$linked->targetOf(
                $name,
                $value,
            )->identity()] = $value;
        }

        return $keyed;
    }
}
