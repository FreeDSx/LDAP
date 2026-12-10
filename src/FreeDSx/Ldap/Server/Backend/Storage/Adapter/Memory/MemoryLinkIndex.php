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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Search\Filter\FilterAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\Backlinks;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Generator;

use function array_keys;
use function array_merge;
use function array_slice;
use function array_values;
use function count;

/**
 * Maintains linked attribute writes, reverse link lookups, and back-link and range projection for in-memory storage.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class MemoryLinkIndex
{
    /**
     * @var array<string, array<string, array<string, true>>> owner DNs keyed by primary forward attribute and target
     */
    private array $linksByTarget = [];

    /**
     * @var array<string, true>|null lowercased primary forward attribute names reversed by at least one back-link
     */
    private ?array $reversedPrimaries = null;

    public function __construct(
        private readonly LinkedAttributes $linkedAttributes,
    ) {}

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
     * Updates the reverse link index for a stored entry, using the delta when only specific links changed.
     */
    public function recordWrite(
        string $ownerLcDn,
        Entry $stored,
        LinkDelta $links,
        ?Entry $previous,
    ): void {
        if ($this->reversedPrimaries() === []) {
            return;
        }
        if ($previous === null) {
            $this->indexOwner(
                $ownerLcDn,
                $stored,
            );

            return;
        }

        $this->rewriteOwner(
            $ownerLcDn,
            $stored,
            $links,
            $previous,
        );
    }

    /**
     * Removes every reverse link originating from an owner entry.
     */
    public function forgetOwner(
        string $ownerLcDn,
        Entry $entry,
    ): void {
        foreach (array_keys($this->reversedPrimaries()) as $primary) {
            $this->unlinkAll(
                $primary,
                $this->valuesOn(
                    $entry,
                    $primary,
                ),
                $ownerLcDn,
            );
        }
    }

    /**
     * Moves the reverse links an owner holds from its old DN to the one it was renamed to.
     */
    public function moveOwner(
        string $fromLcDn,
        string $toLcDn,
        Entry $entry,
    ): void {
        $this->forgetOwner(
            $fromLcDn,
            $entry,
        );
        $this->indexOwner(
            $toLcDn,
            $entry,
        );
    }

    /**
     * Indexes all back-link-reversed forward links carried by an owner entry.
     */
    public function indexOwner(
        string $ownerLcDn,
        Entry $entry,
    ): void {
        foreach (array_keys($this->reversedPrimaries()) as $primary) {
            $this->linkAll(
                $primary,
                $this->valuesOn(
                    $entry,
                    $primary,
                ),
                $ownerLcDn,
            );
        }
    }

    /**
     * Which of the asked values the entry holds, matched by the entry each names and the uid it carries.
     *
     * @param array<string, Entry> $entries
     * @return list<string>
     */
    public function heldLinkValues(
        Dn $owner,
        string $attribute,
        AskedLinks $asked,
        array $entries,
    ): array {
        $found = [];
        $heldValues = $this->linkValues(
            $owner,
            $attribute,
            $entries,
        );

        foreach ($heldValues as $held) {
            $target = $this->linkedAttributes->targetOf(
                $attribute,
                $held,
            );
            $value = $asked->valueOf(
                $target->lcDn,
                $target->uid,
            );

            if ($value !== null) {
                $found[] = $value;
            }
        }

        return $found;
    }

    /**
     * Any single value held by the entry for the linked or back-link attribute.
     *
     * @param array<string, Entry> $entries
     */
    public function anyLinkValue(
        Dn $owner,
        string $attribute,
        array $entries,
    ): ?string {
        $reversed = $this->linkedAttributes->linkedBy($attribute);

        if ($reversed !== null) {
            return $this->firstOwnerOf(
                $reversed,
                $owner->normalizedString(),
                $entries,
            );
        }

        return ($entries[$owner->normalizedString()] ?? null)
            ?->get(
                $this->linkedAttributes->primaryName($attribute),
                true,
            )
            ?->firstValue();
    }

    /**
     * Every value held by the entry for the linked or back-link attribute.
     *
     * @param array<string, Entry> $entries
     * @return list<string>
     */
    public function linkValues(
        Dn $owner,
        string $attribute,
        array $entries,
    ): array {
        $reversed = $this->linkedAttributes->linkedBy($attribute);

        if ($reversed !== null) {
            return $this->ownersOf(
                $reversed,
                $owner->normalizedString(),
                $entries,
            );
        }

        return array_values(
            ($entries[$owner->normalizedString()] ?? null)
                ?->get(
                    $this->linkedAttributes->primaryName($attribute),
                    true,
                )
                ?->getValues() ?? [],
        );
    }

    /**
     * The back-links to derive: those the read returns, its filter names, or its sort keys order by.
     */
    public function backlinksWanted(StorageListOptions $options): Backlinks
    {
        $wanted = $options->projection->backlinks;

        foreach (FilterAttributes::referenced($options->filter) ?? [] as $attribute) {
            $wanted[] = $attribute;
        }
        foreach ($options->sortKeys as $sortKey) {
            $wanted[] = Attribute::normalizeName($sortKey->getAttribute());
        }

        return $this->linkedAttributes
            ->backlinks()
            ->only($wanted);
    }

    /**
     * Projects requested back-links onto a single entry, returning the original when none apply.
     *
     * @param array<string, Entry> $entries
     */
    public function projectOn(
        Entry $entry,
        EntryProjection $projection,
        array $entries,
    ): Entry {
        $backlinks = $this->linkedAttributes
            ->backlinks()
            ->only($projection->backlinks);

        if ($backlinks->isEmpty()) {
            return $entry;
        }

        return $this->attachBacklinks(
            $entry,
            $backlinks,
            $entries,
        );
    }

    /**
     * Projects requested back-links onto every entry in a stream.
     *
     * @param iterable<Entry> $stream
     * @param array<string, Entry> $entries
     * @return Generator<int, Entry>
     */
    public function projectAll(
        iterable $stream,
        Backlinks $backlinks,
        array $entries,
    ): Generator {
        foreach ($stream as $entry) {
            yield $this->attachBacklinks(
                $entry,
                $backlinks,
                $entries,
            );
        }
    }

    /**
     * The entry with each attribute a slice was asked of cut down to it and named for what that left.
     */
    public function sliced(
        Entry $entry,
        EntryProjection $projection,
    ): Entry {
        $cap = $projection->linkCap ?? EntryProjection::DEFAULT_LINK_CAP;
        $sliced = $entry->makeCopy();

        foreach ($projection->windows as $name => $window) {
            $held = $sliced->get(
                $name,
                true,
            );

            if ($held === null) {
                continue;
            }
            $values = array_values($held->getValues());
            $slice = array_slice(
                $values,
                $window->first,
                $window->size($cap),
            );
            $sliced->reset($name);

            if ($slice === []) {
                continue;
            }

            $sliced->set(
                $window->nameFor(
                    $this->linkedAttributes->primaryName($name),
                    count($slice),
                    count($values) > $window->first + count($slice),
                ),
                ...$slice,
            );
        }

        return $sliced;
    }

    /**
     * @param array<string, Entry> $entries
     */
    private function attachBacklinks(
        Entry $entry,
        Backlinks $backlinks,
        array $entries,
    ): Entry {
        $held = $this->backlinksOf(
            $entry->getDn()->normalizedString(),
            $backlinks,
            $entries,
        );

        if ($held === []) {
            return $entry;
        }
        $copy = $entry->makeCopy();

        foreach ($held as $backlink => $values) {
            $copy->set(
                $backlink,
                ...$values,
            );
        }

        return $copy;
    }

    /**
     * The owners naming the target under each back-link asked for.
     *
     * @param array<string, Entry> $entries
     * @return array<string, list<string>>
     */
    private function backlinksOf(
        string $targetLcDn,
        Backlinks $backlinks,
        array $entries,
    ): array {
        $held = [];

        foreach ($backlinks->linkedNames() as $linked) {
            $owners = $this->ownersOf(
                $linked,
                $targetLcDn,
                $entries,
            );
            if ($owners === []) {
                continue;
            }
            foreach ($backlinks->reversing($linked) as $name) {
                $held[$name] = $owners;
            }
        }

        return $held;
    }

    /**
     * @param array<string, Entry> $entries
     * @return list<string>
     */
    private function ownersOf(
        string $linked,
        string $targetLcDn,
        array $entries,
    ): array {
        $primary = $this->primaryKey($linked);
        $ownerDns = [];

        foreach (array_keys($this->linksByTarget[$primary][$targetLcDn] ?? []) as $ownerLcDn) {
            $owner = $entries[(string) $ownerLcDn] ?? null;
            if ($owner !== null) {
                $ownerDns[] = $owner->getDn()->toString();
            }
        }

        return $ownerDns;
    }

    /**
     * @param array<string, Entry> $entries
     */
    private function firstOwnerOf(
        string $linked,
        string $targetLcDn,
        array $entries,
    ): ?string {
        $primary = $this->primaryKey($linked);

        foreach (array_keys($this->linksByTarget[$primary][$targetLcDn] ?? []) as $ownerLcDn) {
            $owner = $entries[(string) $ownerLcDn] ?? null;
            if ($owner !== null) {
                return $owner->getDn()->toString();
            }
        }

        return null;
    }

    private function rewriteOwner(
        string $ownerLcDn,
        Entry $stored,
        LinkDelta $links,
        Entry $previous,
    ): void {
        if ($links->isUntouched()) {
            return;
        }
        if (!$links->isEmpty()) {
            $this->applyDeltaToIndex(
                $ownerLcDn,
                $links,
            );

            return;
        }

        $this->forgetOwner(
            $ownerLcDn,
            $previous,
        );
        $this->indexOwner(
            $ownerLcDn,
            $stored,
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

    private function applyDeltaToIndex(
        string $ownerLcDn,
        LinkDelta $links,
    ): void {
        $reversed = $this->reversedPrimaries();

        foreach ($links->names() as $name) {
            $primary = $this->primaryKey($name);
            if (!isset($reversed[$primary])) {
                continue;
            }
            $this->unlinkAll(
                $primary,
                $links->removed($name),
                $ownerLcDn,
            );
            $this->linkAll(
                $primary,
                $links->added($name),
                $ownerLcDn,
            );
        }
    }

    /**
     * @param list<string> $values
     */
    private function linkAll(
        string $primary,
        array $values,
        string $ownerLcDn,
    ): void {
        foreach ($values as $value) {
            $this->link(
                $primary,
                $this->targetLcDn(
                    $primary,
                    $value,
                ),
                $ownerLcDn,
            );
        }
    }

    /**
     * @param list<string> $values
     */
    private function unlinkAll(
        string $primary,
        array $values,
        string $ownerLcDn,
    ): void {
        foreach ($values as $value) {
            $this->unlink(
                $primary,
                $this->targetLcDn(
                    $primary,
                    $value,
                ),
                $ownerLcDn,
            );
        }
    }

    private function link(
        string $linked,
        string $targetLcDn,
        string $ownerLcDn,
    ): void {
        $this->linksByTarget[$linked][$targetLcDn][$ownerLcDn] = true;
    }

    private function unlink(
        string $linked,
        string $targetLcDn,
        string $ownerLcDn,
    ): void {
        if (!isset($this->linksByTarget[$linked][$targetLcDn][$ownerLcDn])) {
            return;
        }
        unset($this->linksByTarget[$linked][$targetLcDn][$ownerLcDn]);

        if ($this->linksByTarget[$linked][$targetLcDn] === []) {
            unset($this->linksByTarget[$linked][$targetLcDn]);
        }
        if ($this->linksByTarget[$linked] === []) {
            unset($this->linksByTarget[$linked]);
        }
    }

    private function targetLcDn(
        string $linked,
        string $value,
    ): string {
        return $this->linkedAttributes->targetOf(
            $linked,
            $value,
        )->lcDn;
    }

    /**
     * @return list<string>
     */
    private function valuesOn(
        Entry $entry,
        string $attribute,
    ): array {
        return array_values(
            $entry->get(
                $attribute,
                true,
            )?->getValues() ?? [],
        );
    }

    /**
     * @return array<string, true>
     */
    private function reversedPrimaries(): array
    {
        if ($this->reversedPrimaries !== null) {
            return $this->reversedPrimaries;
        }
        $primaries = [];

        foreach ($this->linkedAttributes->backlinks()->linkedNames() as $linked) {
            $primaries[$this->primaryKey($linked)] = true;
        }

        return $this->reversedPrimaries = $primaries;
    }

    private function primaryKey(string $attribute): string
    {
        return Attribute::normalizeName($this->linkedAttributes->primaryName($attribute));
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
