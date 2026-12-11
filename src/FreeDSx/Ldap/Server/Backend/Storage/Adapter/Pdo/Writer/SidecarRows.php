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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Writer;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\SqlFilterUtility;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\NoSubstringIndex;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SubstringIndex\SubstringIndexInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

/**
 * Builds and diffs the attribute-value sidecar rows representing an entry.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SidecarRows
{
    public function __construct(
        private AttributeIndexForms $indexForms,
        private LinkedAttributes $linked,
        private SubstringIndexInterface $substringIndex = new NoSubstringIndex(),
    ) {}

    /**
     * Every sidecar row the entry requires for a full write or index rebuild.
     *
     * @return list<array{string, string, string}> [attr_name_lower, value_lower, value_original]
     */
    public function forEntry(Entry $entry): array
    {
        $rows = [];

        foreach ($entry->getAttributes() as $attribute) {
            // Linked values live in the link table rather than the value sidecar.
            if ($this->linked->heldApart($attribute)) {
                continue;
            }
            $attrNameLower = Attribute::normalizeName($attribute->getName());

            foreach ($attribute->getValues() as $value) {
                $rows[] = [
                    $attrNameLower,
                    $this->valueLower(
                        $attrNameLower,
                        $value,
                    ),
                    $this->valueOriginal(
                        $attrNameLower,
                        $value,
                    ),
                ];
            }
        }

        return $rows;
    }

    /**
     * Computes the deletions and insertions needed to move the sidecar from the currently stored entry to the next.
     */
    public function diff(
        Entry $entry,
        Entry $current,
    ): SidecarDelta {
        $next = $this->valuesByName($entry);
        $previous = $this->valuesByName($current);
        $changed = $this->changedNames(
            $next,
            $previous,
        );

        if ($changed === []) {
            return new SidecarDelta();
        }
        $removed = [];
        $added = [];

        // Gathered across every changed attribute in sorted order to keep sidecar lock order uniform across writers.
        foreach ($changed as $name) {
            [$attrRemoved, $attrAdded] = $this->diffAttribute(
                $name,
                $next[$name] ?? [],
                $previous[$name] ?? [],
            );

            foreach ($attrRemoved as $row) {
                $removed[] = $row;
            }

            foreach ($attrAdded as $row) {
                $added[] = $row;
            }
        }

        return new SidecarDelta(
            $changed,
            $removed,
            $added,
        );
    }

    /**
     * Computes the deletions and insertions needed to move one attribute from its stored values to its next ones.
     *
     * @param list<string> $next
     * @param list<string> $previous
     *
     * @return array{list<array{string, string}>, list<array{string, string, string}>}
     */
    private function diffAttribute(
        string $name,
        array $next,
        array $previous,
    ): array {
        if ($this->substringIndex->readsOriginalValue($name)) {
            return $this->diffBuckets(
                $name,
                $next,
                $previous,
            );
        }

        return $this->diffKeys(
            $name,
            $next,
            $previous,
        );
    }

    /**
     * Diffs an attribute whose sidecar never stores value_original by its truncated index key alone.
     *
     * @param list<string> $next
     * @param list<string> $previous
     *
     * @return array{list<array{string, string}>, list<array{string, string, string}>}
     */
    private function diffKeys(
        string $name,
        array $next,
        array $previous,
    ): array {
        $wanted = $this->keysByLower(
            $name,
            $next,
        );
        $held = $this->keysByLower(
            $name,
            $previous,
        );
        $removed = [];
        $added = [];

        $deleted = array_diff_key(
            $held,
            $wanted,
        );
        foreach ($deleted as $valueLower) {
            $removed[] = [$name, $valueLower];
        }

        $inserted = array_diff_key(
            $wanted,
            $held,
        );
        foreach ($inserted as $valueLower) {
            $added[] = [$name, $valueLower, ''];
        }

        return [$removed, $added];
    }

    /**
     * Diffs an attribute that stores value_original per value_lower bucket, replacing any changed bucket whole.
     *
     * @param list<string> $next
     * @param list<string> $previous
     *
     * @return array{list<array{string, string}>, list<array{string, string, string}>}
     */
    private function diffBuckets(
        string $name,
        array $next,
        array $previous,
    ): array {
        $wanted = $this->bucketsByLower(
            $name,
            $next,
        );
        $held = $this->bucketsByLower(
            $name,
            $previous,
        );
        $removed = [];
        $added = [];

        foreach ($held as $key => [$valueLower, $heldOriginals]) {
            if (isset($wanted[$key]) && $wanted[$key][1] === $heldOriginals) {
                continue;
            }
            $removed[] = [$name, $valueLower];
        }

        foreach ($wanted as $key => [$valueLower, $wantedOriginals]) {
            if (isset($held[$key]) && $held[$key][1] === $wantedOriginals) {
                continue;
            }

            if (is_string($wantedOriginals)) {
                $added[] = [$name, $valueLower, $wantedOriginals];

                continue;
            }

            foreach ($wantedOriginals as $valueOriginal) {
                $added[] = [$name, $valueLower, $valueOriginal];
            }
        }

        return [$removed, $added];
    }

    /**
     * One attribute's distinct truncated index keys, held as string values to avoid PHP numeric-key casts.
     *
     * @param list<string> $values
     *
     * @return array<int|string, string>
     */
    private function keysByLower(
        string $attrNameLower,
        array $values,
    ): array {
        $keys = [];

        foreach ($values as $value) {
            $key = $this->valueLower(
                $attrNameLower,
                $value,
            );
            $keys[$key] = $key;
        }

        return $keys;
    }

    /**
     * One attribute's rows grouped by value_lower, promoting to a sorted map only when distinct originals collide.
     *
     * @param list<string> $values
     *
     * @return array<int|string, array{string, string|array<int|string, string>}>
     */
    private function bucketsByLower(
        string $attrNameLower,
        array $values,
    ): array {
        /** @var array<int|string, array{string, string|array<int|string, string>}> $rows */
        $rows = [];
        /** @var array<int|string, true> $colliding */
        $colliding = [];

        foreach ($values as $value) {
            $key = $this->valueLower(
                $attrNameLower,
                $value,
            );
            $original = $this->preparedSubstring(
                $attrNameLower,
                $value,
            );

            if (!isset($rows[$key])) {
                $rows[$key] = [$key, $original];

                continue;
            }

            if (is_array($rows[$key][1])) {
                $rows[$key][1][$original] = $original;

                continue;
            }

            if ($rows[$key][1] === $original) {
                continue;
            }

            $first = $rows[$key][1];
            $rows[$key][1] = [
                $first => $first,
                $original => $original,
            ];
            $colliding[$key] = true;
        }

        foreach (array_keys($colliding) as $key) {
            if (isset($rows[$key]) && is_array($rows[$key][1])) {
                ksort(
                    $rows[$key][1],
                    SORT_STRING,
                );
            }
        }

        return $rows;
    }

    /**
     * Lowercased names whose value set differs between the two entries, sorted in one order across writers.
     *
     * @param array<string, list<string>> $next
     * @param array<string, list<string>> $previous
     *
     * @return list<string>
     */
    private function changedNames(
        array $next,
        array $previous,
    ): array {
        $changed = [];
        foreach ($next as $name => $values) {
            if (($previous[$name] ?? null) !== $values) {
                $changed[] = $name;
            }
        }

        foreach ($previous as $name => $values) {
            if (!isset($next[$name])) {
                $changed[] = $name;
            }
        }

        sort(
            $changed,
            SORT_STRING,
        );

        return $changed;
    }

    /**
     * Attribute values keyed by lowercased name and sorted, merging every option-bearing form into one key.
     *
     * @return array<string, list<string>>
     */
    private function valuesByName(Entry $entry): array
    {
        $byName = [];

        foreach ($entry->getAttributes() as $attribute) {
            // Linked values live in the link table rather than the value sidecar.
            if ($this->linked->heldApart($attribute)) {
                continue;
            }
            $name = Attribute::normalizeName($attribute->getName());
            $byName[$name] ??= [];

            foreach ($attribute->getValues() as $value) {
                $byName[$name][] = $value;
            }
        }

        foreach ($byName as $name => $values) {
            if (count($values) > 1) {
                sort(
                    $byName[$name],
                    SORT_STRING,
                );
            }
        }

        return $byName;
    }

    /**
     * Kept only for an index that reads it back, in the form the SUBSTR rule matches a fragment against.
     */
    private function valueOriginal(
        string $attribute,
        string $value,
    ): string {
        if (!$this->substringIndex->readsOriginalValue($attribute)) {
            return '';
        }

        return $this->preparedSubstring(
            $attribute,
            $value,
        );
    }

    /**
     * The value prepared as the attribute's SUBSTR rule matches a fragment against, or empty when none applies.
     */
    private function preparedSubstring(
        string $attribute,
        string $value,
    ): string {
        return $this->indexForms->substringKey(
            $attribute,
            $value,
        ) ?? '';
    }

    /**
     * A value its rule cannot key still gets a row, so presence, sorting and scope checks keep seeing it.
     */
    private function valueLower(
        string $attribute,
        string $value,
    ): string {
        $key = $this->indexForms->key(
            $attribute,
            $value,
        );

        return $key === null
            ? SqlFilterUtility::normalize($value)
            : SqlFilterUtility::truncate($key);
    }
}
