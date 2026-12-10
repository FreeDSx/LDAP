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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality;

use FreeDSx\Ldap\Entry\Entry;

/**
 * The entries holding each equality key of an indexed attribute, kept as an in-memory store writes.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class MemoryEqualityIndex
{
    /**
     * @var array<string, array<string, array<string, true>>> holder DNs keyed by primary name and value key
     */
    private array $holdersByKey = [];

    public function __construct(private readonly MemoryEqualityKeys $equalityKeys) {}

    /**
     * Replaces what the index holds for an entry with the values it now stores.
     */
    public function recordWrite(
        string $lcDn,
        Entry $stored,
        ?Entry $previous,
    ): void {
        $values = $this->equalityKeys->valuesOf($stored);
        $held = $previous === null
            ? []
            : $this->equalityKeys->valuesOf($previous);

        // Most writes leave the indexed values alone, which spares keying them twice.
        if ($held === $values) {
            return;
        }
        $this->unlinkValues(
            $lcDn,
            $held,
        );
        $this->linkValues(
            $lcDn,
            $values,
        );
    }

    /**
     * Removes every key an entry is held under.
     */
    public function forget(
        string $lcDn,
        Entry $entry,
    ): void {
        $this->unlinkValues(
            $lcDn,
            $this->equalityKeys->valuesOf($entry),
        );
    }

    /**
     * Moves every key an entry is held under from its old DN to the one it was renamed to.
     */
    public function move(
        string $fromLcDn,
        string $toLcDn,
        Entry $entry,
    ): void {
        $values = $this->equalityKeys->valuesOf($entry);
        $this->unlinkValues(
            $fromLcDn,
            $values,
        );
        $this->linkValues(
            $toLcDn,
            $values,
        );
    }

    /**
     * The entries that may hold a value equal to the asserted one, or null when the index cannot answer it.
     *
     * @return array<string, true>|null
     */
    public function candidates(
        string $attribute,
        string $value,
    ): ?array {
        $primary = $this->equalityKeys->indexedName($attribute);
        if ($primary === null) {
            return null;
        }
        $key = $this->equalityKeys->keyOf(
            $primary,
            $value,
        );
        if ($key === null) {
            return null;
        }

        return $this->holdersByKey[$primary][$key] ?? [];
    }

    /**
     * @param array<string, list<string>> $valuesByName
     */
    private function linkValues(
        string $lcDn,
        array $valuesByName,
    ): void {
        foreach ($valuesByName as $primary => $values) {
            foreach ($values as $value) {
                $key = $this->equalityKeys->keyOf(
                    $primary,
                    $value,
                );
                // A value its rule cannot key equals no assertion and need not be held.
                if ($key !== null) {
                    $this->holdersByKey[$primary][$key][$lcDn] = true;
                }
            }
        }
    }

    /**
     * @param array<string, list<string>> $valuesByName
     */
    private function unlinkValues(
        string $lcDn,
        array $valuesByName,
    ): void {
        foreach ($valuesByName as $primary => $values) {
            foreach ($values as $value) {
                $key = $this->equalityKeys->keyOf(
                    $primary,
                    $value,
                );
                if ($key === null) {
                    continue;
                }
                unset($this->holdersByKey[$primary][$key][$lcDn]);

                if (($this->holdersByKey[$primary][$key] ?? null) === []) {
                    unset($this->holdersByKey[$primary][$key]);
                }
            }
        }
    }
}
