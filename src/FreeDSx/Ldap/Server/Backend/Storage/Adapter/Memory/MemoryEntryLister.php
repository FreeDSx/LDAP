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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link\MemoryLinkProjector;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SortKeyComparator;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Subentry\SubentryDetector;
use Generator;

use function array_filter;
use function array_keys;
use function array_slice;
use function array_values;
use function count;
use function intdiv;
use function iterator_to_array;
use function microtime;

/**
 * Streams, filters by scope, projects, sorts, slices, and pages entries from an in-memory dataset.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryEntryLister
{
    public function __construct(
        private SortKeyComparator $sortKeyComparator,
        private MemoryCandidateNarrower $narrower,
        private MemoryLinkProjector $projector,
    ) {}

    /**
     * Streams entries matching the requested scope, projection, sort order, and page bounds.
     */
    public function list(
        StorageListOptions $options,
        MemoryDataset $dataset,
    ): EntryStream {
        $scoped = $this->yieldByScope(
            $options,
            $this->candidatesFor(
                $options,
                $dataset,
            ),
        );
        $arranged = $this->arranged(
            $this->projected(
                $scoped,
                $options,
                $dataset,
            ),
            $options,
        );

        if ($options->sortKeys === []) {
            return EntryStream::positioned($this->pageByKey(
                $arranged,
                $dataset,
                $options,
            ));
        }

        return EntryStream::positioned($this->pageByCount(
            $arranged,
            $options,
        ));
    }

    /**
     * Every root DN whose parent is absent from the dataset.
     *
     * @param array<string, Entry> $entries Entries keyed by normalised DN string
     * @return list<Dn>
     */
    public function rootDnList(array $entries): array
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
     * @param iterable<Entry> $entries
     * @return iterable<Entry>
     */
    private function projected(
        iterable $entries,
        StorageListOptions $options,
        MemoryDataset $dataset,
    ): iterable {
        $backlinks = $this->projector->backlinksWanted($options);

        if (!$backlinks->isEmpty()) {
            $entries = $this->projector->projectAll(
                $entries,
                $backlinks,
                $dataset->links,
                $dataset->entries,
            );
        }
        if (!$options->projection->withHasSubordinates) {
            return $entries;
        }

        return $this->withChildFlag(
            $entries,
            $dataset->childrenOf,
        );
    }

    /**
     * @param iterable<Entry> $entries
     * @return iterable<Entry>
     */
    private function arranged(
        iterable $entries,
        StorageListOptions $options,
    ): iterable {
        if ($options->sortKeys !== []) {
            $entries = $this->sorted(
                $entries,
                $options,
            );
        }
        // A range cuts an attribute down only after the sort has ordered by every value it holds.
        if ($options->projection->windows === []) {
            return $entries;
        }

        return $this->slicing(
            $entries,
            $options->projection,
        );
    }

    /**
     * Collects and sorts only once the stream is read, where the client's signal can stop the collection.
     *
     * @param iterable<Entry> $entries
     * @return Generator<int, Entry>
     */
    private function sorted(
        iterable $entries,
        StorageListOptions $options,
    ): Generator {
        /**
         * @var list<Entry> $collected
         */
        $collected = iterator_to_array(
            $entries,
            false,
        );

        yield from $this->sortKeyComparator->sort(
            $collected,
            $options->sortKeys,
        );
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
            yield $this->projector->sliced(
                $entry,
                $projection,
            );
        }
    }

    /**
     * The entries a list could hand over, narrowed to the base's children for one level and past the cursor for a walk.
     *
     * @return Generator<string, Entry> in ascending key order
     */
    private function candidatesFor(
        StorageListOptions $options,
        MemoryDataset $dataset,
    ): Generator {
        $candidates = $this->candidateDNs(
            $options,
            $dataset,
        );
        $after = $options->bounds->resumeAfter()?->position;
        $start = $after === null || $options->sortKeys !== []
            ? 0
            : self::firstPast(
                $candidates,
                $dataset->keys,
                $after,
            );
        $slice = $start === 0
            ? $candidates
            : array_slice(
                $candidates,
                $start,
            );

        foreach ($slice as $lcDn) {
            $lcDn = (string) $lcDn;

            if (isset($dataset->entries[$lcDn])) {
                yield $lcDn => $dataset->entries[$lcDn];
            }
        }
    }

    /**
     * @return list<array-key>
     */
    private function candidateDNs(
        StorageListOptions $options,
        MemoryDataset $dataset,
    ): array {
        $narrowed = $this->narrower->narrow(
            $options->filter,
            $dataset,
        );

        if ($narrowed !== null) {
            return $this->filterByOneLevel(
                $narrowed,
                $options,
                $dataset,
            );
        }

        return $options->scope->subtree
            ? array_keys($dataset->entries)
            : array_keys($dataset->childrenOf[$options->scope->baseDn->normalizedString()] ?? []);
    }

    /**
     * @param list<string> $candidates
     * @return list<string>
     */
    private function filterByOneLevel(
        array $candidates,
        StorageListOptions $options,
        MemoryDataset $dataset,
    ): array {
        if ($options->scope->subtree) {
            return $candidates;
        }
        $children = $dataset->childrenOf[$options->scope->baseDn->normalizedString()] ?? [];

        if ($children === []) {
            return [];
        }

        return array_values(array_filter(
            $candidates,
            static fn(string $lcDn): bool => isset($children[$lcDn]),
        ));
    }

    /**
     * Where the first DN keyed past the cursor sits, found by halving since the DNs are in ascending key order.
     *
     * @param list<array-key> $candidates
     * @param array<string, int> $keys
     */
    private static function firstPast(
        array $candidates,
        array $keys,
        int $after,
    ): int {
        $low = 0;
        $high = count($candidates);

        while ($low < $high) {
            $mid = intdiv(
                $low + $high,
                2,
            );
            if (($keys[$candidates[$mid]] ?? 0) <= $after) {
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
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function pageByKey(
        iterable $entries,
        MemoryDataset $dataset,
        StorageListOptions $options,
    ): Generator {
        $after = $options->bounds->resumeAfter()?->position;
        $cursor = $options->bounds->resumeAfter();
        $limit = $options->bounds->limit();
        $taken = 0;
        $hasMore = false;

        foreach ($entries as $entry) {
            $key = $dataset->keys[$entry->getDn()->normalizedString()] ?? null;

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
        $bounds = $options->bounds;
        $checkAt = $bounds->nextCheckAt();
        $scope = $options->scope;

        foreach ($entries as $normDn => $entry) {
            if ($checkAt !== INF && ($now = microtime(true)) >= $checkAt) {
                $checkAt = $bounds->check($now);
            }

            $entryDn = Dn::fromCanonical((string) $normDn);
            $isVisible = $this->isVisibleInScope(
                $entry,
                $entryDn,
                $scope,
            );

            if ($isVisible) {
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
            && !$this->isWithinExcludedSuffix(
                $entryDn,
                $scope->excludedSuffixes,
            )
            && SubentryDetector::isVisibleUnder(
                $entry,
                $scope->subentries,
            );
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
