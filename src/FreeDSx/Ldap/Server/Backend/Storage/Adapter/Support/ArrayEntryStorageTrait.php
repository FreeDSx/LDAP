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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Search\Filter\FilterAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\TimeLimitExceededException;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\Backlinks;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Subentry\SubentryDetector;
use Generator;

/**
 * Scope-filtered list helpers for array-backed stores; composes DefaultHasChildrenTrait (use that directly for DB-backed adapters).
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
trait ArrayEntryStorageTrait
{
    use DefaultHasChildrenTrait;

    private SortKeyComparator $sortKeyComparator;

    private LinkedAttributes $linkedAttributes;

    /**
     * @param array<string, Entry> $entries Entries keyed by normalised DN string
     * @param array<string, int> $keys Entry key per normalised DN string
     * @param array<string, array<string, true>> $childrenOf Child normalised DN strings, keyed by a parent's that has any
     */
    private function listFromArray(
        StorageListOptions $options,
        array $entries,
        array $keys,
        array $childrenOf,
    ): EntryStream {
        $scoped = $this->yieldByScope(
            $options,
            $this->candidatesFor(
                $options,
                $entries,
                $keys,
                $childrenOf,
            ),
        );
        $backlinks = $this->backlinksWanted($options);

        if (!$backlinks->isEmpty()) {
            $scoped = $this->withBacklinks(
                $scoped,
                $this->backlinksIn($entries, $backlinks),
            );
        }
        if ($options->projection->withHasSubordinates) {
            $scoped = $this->withChildFlag(
                $scoped,
                $childrenOf,
            );
        }
        if ($options->sortKeys !== []) {
            /** @var list<Entry> $collected */
            $collected = iterator_to_array(
                $scoped,
                preserve_keys: false,
            );
            $scoped = $this->sortKeyComparator->sort(
                $collected,
                $options->sortKeys,
            );
        }
        // A range cuts an attribute down only after the sort has ordered by every value it holds.
        if ($options->projection->windows !== []) {
            $scoped = $this->slicing(
                $scoped,
                $options->projection,
            );
        }
        if ($options->sortKeys === []) {
            return EntryStream::positioned($this->pageByKey(
                $scoped,
                $keys,
                $options,
            ));
        }

        return EntryStream::positioned($this->pageByCount(
            $scoped,
            $options,
        ));
    }

    /**
     * @param iterable<Entry> $entries
     * @return Generator<int, Entry>
     */
    private function slicing(
        iterable $entries,
        EntryProjection $projection,
    ): Generator {
        foreach ($entries as $entry) {
            yield $this->sliced($entry, $projection);
        }
    }

    /**
     * The entry with each attribute a slice was asked of cut down to it and named for what that left.
     */
    private function sliced(
        Entry $entry,
        EntryProjection $projection,
    ): Entry {
        $cap = $projection->linkCap ?? EntryProjection::DEFAULT_LINK_CAP;
        $sliced = $entry->makeCopy();

        foreach ($projection->windows as $name => $window) {
            $held = $sliced->get($name, true);

            if ($held === null) {
                continue;
            }
            $values = array_values($held->getValues());
            $slice = array_slice($values, $window->first, $window->size($cap));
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
     * The back-links to derive: those the read returns, its filter names or its sort keys order by.
     */
    private function backlinksWanted(StorageListOptions $options): Backlinks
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
     * One entry carrying the back-links a read asked for.
     *
     * @param array<string, Entry> $entries
     */
    private function withBacklinksOn(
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
        $named = $this->backlinksIn($entries, $backlinks);

        foreach ($this->withBacklinks([$entry], $named) as $withBacklinks) {
            return $withBacklinks;
        }

        return $entry;
    }

    /**
     * Which entries each entry is named by.
     *
     * @param array<string, Entry> $entries
     *
     * @return array<string, array<string, list<string>>>
     */
    private function backlinksIn(
        array $entries,
        Backlinks $backlinks,
    ): array {
        $named = [];

        foreach ($backlinks->linkedNames() as $linked) {
            $names = $backlinks->reversing($linked);

            foreach ($this->ownersByTarget($entries, $linked) as $target => $owners) {
                $named[$target] = [
                    ...$named[$target] ?? [],
                    ...array_fill_keys($names, $owners),
                ];
            }
        }

        return $named;
    }

    /**
     * The entries naming each target through one linked attribute.
     *
     * @param array<string, Entry> $entries
     *
     * @return array<string, list<string>> Keyed by the target's normalised DN
     */
    private function ownersByTarget(
        array $entries,
        string $linked,
    ): array {
        $owners = [];

        foreach ($entries as $entry) {
            foreach ($entry->get($linked, true)?->getValues() ?? [] as $value) {
                $owners[Dn::normalized($value)][] = $entry->getDn()->toString();
            }
        }

        return $owners;
    }

    /**
     * @param iterable<Entry> $entries
     * @param array<string, array<string, list<string>>> $named
     * @return Generator<int, Entry>
     */
    private function withBacklinks(
        iterable $entries,
        array $named,
    ): Generator {
        foreach ($entries as $entry) {
            $held = $named[$entry->getDn()->normalizedString()] ?? [];
            if ($held === []) {
                yield $entry;

                continue;
            }
            $copy = $entry->makeCopy();

            foreach ($held as $backlink => $values) {
                $copy->set($backlink, ...$values);
            }

            yield $copy;
        }
    }

    /**
     * The entries a list could hand over, narrowed to the base's children for one level and past the cursor for a walk.
     *
     * @param array<string, Entry> $entries
     * @param array<string, int> $keys
     * @param array<string, array<string, true>> $childrenOf
     *
     * @return Generator<string, Entry> in ascending key order
     */
    private function candidatesFor(
        StorageListOptions $options,
        array $entries,
        array $keys,
        array $childrenOf,
    ): Generator {
        $dns = $options->scope->subtree
            ? array_keys($entries)
            : array_keys($childrenOf[$options->scope->baseDn->normalizedString()] ?? []);
        $after = $options->bounds->resumeAfter()?->position;
        $start = $after === null || $options->sortKeys !== []
            ? 0
            : self::firstPast(
                $dns,
                $keys,
                $after,
            );

        foreach (array_slice($dns, $start) as $lcDn) {
            $lcDn = (string) $lcDn;

            if (isset($entries[$lcDn])) {
                yield $lcDn => $entries[$lcDn];
            }
        }
    }

    /**
     * Where the first DN keyed past the cursor sits, found by halving since the DNs are in ascending key order.
     *
     * @param list<array-key> $dns
     * @param array<string, int> $keys
     */
    private static function firstPast(
        array $dns,
        array $keys,
        int $after,
    ): int {
        $low = 0;
        $high = count($dns);

        while ($low < $high) {
            $mid = intdiv(
                $low + $high,
                2,
            );
            if (($keys[$dns[$mid]] ?? 0) <= $after) {
                $low = $mid + 1;

                continue;
            }
            $high = $mid;
        }

        return $low;
    }

    /**
     * @param iterable<Entry> $entries
     * @param array<string, mixed> $parents keyed by the normalised DN of each entry that has children
     * @return Generator<int, Entry>
     */
    private function withChildFlag(
        iterable $entries,
        array $parents,
    ): Generator {
        foreach ($entries as $entry) {
            $flagged = $entry->makeCopy();
            $flagged->set(
                AttributeTypeOid::NAME_HAS_SUBORDINATES,
                isset($parents[$entry->getDn()->normalizedString()]) ? 'TRUE' : 'FALSE',
            );

            yield $flagged;
        }
    }

    /**
     * Hands over the window $options asks for, resuming past the key it names.
     *
     * @param iterable<Entry> $entries
     * @param array<string, int> $keys Entry key per normalised DN string
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function pageByKey(
        iterable $entries,
        array $keys,
        StorageListOptions $options,
    ): Generator {
        $after = $options->bounds->resumeAfter()?->position;
        $cursor = $options->bounds->resumeAfter();
        $limit = $options->bounds->limit();
        $taken = 0;
        $hasMore = false;

        foreach ($entries as $entry) {
            $key = $keys[$entry->getDn()->normalizedString()] ?? null;

            if ($after !== null && $key !== null && $key <= $after) {
                continue;
            }

            // Seen but not handed over: its only job is to prove the result did not end here.
            if ($limit !== null && $taken >= $limit) {
                $hasMore = true;

                break;
            }

            $taken++;

            if ($key !== null) {
                $cursor = PageCursor::afterEntry($key);
            }

            yield new FetchedEntry(
                $entry,
                $key !== null
                    ? $cursor
                    : null,
            );
        }

        return new FetchedBatch(
            $taken,
            $cursor,
            $hasMore,
        );
    }

    /**
     * Hands over the window $options asks for, resuming by how much was already delivered.
     *
     * A sort defines its own order that the key says nothing about, so the count is the only position that means
     * anything. The sort is recomputed identically for every page.
     *
     * @param iterable<Entry> $entries
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function pageByCount(
        iterable $entries,
        StorageListOptions $options,
    ): Generator {
        $delivered = $options->bounds->resumeAfter()->position ?? 0;
        $limit = $options->bounds->limit();
        $skipped = 0;
        $taken = 0;
        $hasMore = false;

        foreach ($entries as $entry) {
            if ($skipped < $delivered) {
                $skipped++;

                continue;
            }

            if ($limit !== null && $taken >= $limit) {
                $hasMore = true;

                break;
            }

            $taken++;

            yield new FetchedEntry(
                $entry,
                PageCursor::afterSorted($delivered + $taken),
            );
        }

        return new FetchedBatch(
            $taken,
            PageCursor::afterSorted($delivered + $taken),
            $hasMore,
        );
    }

    /**
     * @param array<string, Entry> $entries Entries keyed by normalised DN string
     * @return list<Dn>
     */
    private function rootDnListFromArray(array $entries): array
    {
        $roots = [];
        foreach (array_keys($entries) as $normDn) {
            $normDn = (string) $normDn;
            $parent = (new Dn($normDn))->getParent()?->toString() ?? '';
            if ($parent === '' || !isset($entries[$parent])) {
                $roots[] = new Dn($normDn);
            }
        }

        return $roots;
    }

    /**
     * Entries in scope, in insertion order, which is ascending key order since keys are handed out on insert and a
     * rename re-keys the array in place.
     *
     * @param iterable<string, Entry> $entries Entries keyed by normalised DN string
     * @return Generator<int, Entry>
     */
    private function yieldByScope(
        StorageListOptions $options,
        iterable $entries,
    ): Generator {
        $deadline = $options->bounds->deadline;
        $scope = $options->scope;

        foreach ($entries as $normDn => $entry) {
            if ($deadline !== null && microtime(true) >= $deadline) {
                throw new TimeLimitExceededException();
            }

            $entryDn = Dn::fromCanonical((string) $normDn);

            if ($this->isVisibleInScope($entry, $entryDn, $scope)) {
                yield $entry;
            }
        }
    }

    /**
     * Whether the entry is within the scope, outside any reserved context, and of the selected subentry population.
     */
    private function isVisibleInScope(
        Entry $entry,
        Dn $entryDn,
        ListScope $scope,
    ): bool {
        $inScope = $scope->subtree
            ? $entryDn->isDescendantOf($scope->baseDn)
            : $entryDn->isChildOf($scope->baseDn);

        return $inScope
            && !$this->isWithinExcludedSuffix($entryDn, $scope->excludedSuffixes)
            && SubentryDetector::isVisibleUnder($entry, $scope->subentries);
    }

    /**
     * Whether the DN falls in a reserved context the list must not cross into.
     *
     * @param list<Dn> $excludedSuffixes
     */
    private function isWithinExcludedSuffix(
        Dn $dn,
        array $excludedSuffixes,
    ): bool {
        foreach ($excludedSuffixes as $suffix) {
            if ($dn->equals($suffix) || $dn->isDescendantOf($suffix)) {
                return true;
            }
        }

        return false;
    }
}
