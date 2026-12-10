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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

use function array_keys;
use function array_merge;

/**
 * Applies the linked values a write carries to the entry an in-memory store holds.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryLinkApplier
{
    public function __construct(private LinkedAttributes $linkedAttributes) {}

    /**
     * Refuses a write before it changes anything when a linked value it adds carries a uid no store keeps.
     *
     * @throws OperationException when a value carries a uid longer than a store keeps
     */
    public function assertStorable(
        Entry $entry,
        LinkDelta $links,
    ): void {
        $added = $this->linksAdded(
            $entry,
            $links,
        );

        foreach ($added as $name => $values) {
            foreach ($values as $value) {
                $this->linkedAttributes->targetOf(
                    $name,
                    $value,
                )->assertStorable();
            }
        }
    }

    /**
     * Applies link semantics to an entry being stored, preserving untouched links or merging deltas.
     */
    public function applyLinks(
        Entry $entry,
        LinkDelta $links,
        ?Entry $previous,
    ): Entry {
        if ($links->isUntouched()) {
            return $this->withLinksOf(
                $entry,
                $previous,
            );
        }

        // Written whole, the entry holds every value it links, though under the client's spelling.
        if ($links->isEmpty()) {
            return $this->linkedAttributes->withSchemaNames($entry);
        }

        return $this->withDelta(
            $entry,
            $links,
            $previous,
        );
    }

    /**
     * A delta names only what changes, and the entry carrying it no longer holds the attribute it changes.
     */
    private function withDelta(
        Entry $entry,
        LinkDelta $links,
        ?Entry $previous,
    ): Entry {
        $updated = $this->withLinksOf(
            $entry,
            $previous,
        );
        if ($updated === $entry) {
            $updated = $entry->makeCopy();
        }

        foreach ($links->names() as $name) {
            $primary = $this->linkedAttributes->primaryName($name);
            $values = $this->mergedValues(
                $name,
                $links,
                $previous?->get(
                    $primary,
                    true,
                )?->getValues() ?? [],
            );

            $values === []
                ? $updated->reset($primary)
                : $updated->set(
                    $primary,
                    ...$values,
                );
        }

        return $updated;
    }

    /**
     * @param array<string> $held
     * @return list<string>
     */
    private function mergedValues(
        string $name,
        LinkDelta $links,
        array $held,
    ): array {
        return array_merge(
            $this->withoutLinkValues(
                $name,
                $held,
                $links->removed($name),
            ),
            $links->added($name),
        );
    }

    /**
     * @param array<string> $held
     * @param list<string> $removed
     * @return list<string>
     */
    private function withoutLinkValues(
        string $name,
        array $held,
        array $removed,
    ): array {
        $gone = [];

        foreach ($removed as $value) {
            $gone[$this->linkIdentity(
                $name,
                $value,
            )] = true;
        }
        $kept = [];

        foreach ($held as $value) {
            $identity = $this->linkIdentity(
                $name,
                $value,
            );
            if (!isset($gone[$identity])) {
                $kept[] = $value;
            }
        }

        return $kept;
    }

    private function linkIdentity(
        string $name,
        string $value,
    ): string {
        return $this->linkedAttributes->targetOf(
            $name,
            $value,
        )->identity();
    }

    /**
     * @return array<string, list<string>>
     */
    private function linksAdded(
        Entry $entry,
        LinkDelta $links,
    ): array {
        if ($links->isUntouched()) {
            return [];
        }
        if ($links->isEmpty()) {
            return $this->linkedAttributes->valuesOf($entry);
        }
        $added = [];

        foreach ($links->names() as $name) {
            $added[$name] = $links->added($name);
        }

        return $added;
    }

    private function withLinksOf(
        Entry $entry,
        ?Entry $holder,
    ): Entry {
        $held = $holder === null
            ? []
            : $this->linkedAttributes->valuesOf($holder);
        $carried = $holder === null
            ? []
            : $this->linkedAttributes->valuesOf($entry);

        if ($held === [] && $carried === []) {
            return $entry;
        }
        $restored = $entry->makeCopy();

        foreach (array_keys($carried) as $name) {
            $restored->reset($this->linkedAttributes->primaryName($name));
            $restored->reset($name);
        }
        foreach ($held as $name => $values) {
            $restored->set(
                $this->linkedAttributes->primaryName($name),
                ...$values,
            );
        }

        return $restored;
    }
}
