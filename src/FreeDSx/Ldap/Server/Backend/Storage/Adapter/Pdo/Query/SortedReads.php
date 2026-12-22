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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\SortKeySpec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextScope;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\SqlFilter\FilterTranslatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedBatch;
use FreeDSx\Ldap\Server\Backend\Storage\FetchedEntry;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\SortedWindow;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Generator;

use function array_map;
use function array_values;
use function count;

/**
 * Reads a sorted list a window of sorted keys at a time, resuming within a window the caller kept or by position.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SortedReads
{
    public function __construct(
        private SortedListReader $sortedReader,
        private KeyedRows $keyedRows,
        private SqlSortKeys $sortKeys,
        private FilterTranslatorInterface $translator,
        private EntryRows $rows,
    ) {}

    /**
     * The list's entries in sort order, its filter taken as far as SQL can take it.
     */
    public function stream(
        StorageListOptions $options,
        ?NamingContextScope $namingContext = null,
    ): EntryStream {
        $filterResult = $this->translator->translate(
            $options->filter,
            $namingContext?->key,
        );
        $exact = $filterResult?->isExact === true;
        if ($exact) {
            $options = $options->forMatches();
        }

        return EntryStream::positioned(
            $this->generateSortedBatches(
                ListQuerySpec::fromOptions(
                    $options,
                    $filterResult,
                    null,
                    $this->sortSpecs($options),
                    $namingContext,
                ),
                $options,
                $options->bounds->rowsToRead(),
            ),
            $exact,
        );
    }

    /**
     * @return list<SortKeySpec>
     */
    private function sortSpecs(StorageListOptions $options): array
    {
        return array_values(array_map(
            $this->sortKeys->specOf(...),
            $options->sortKeys,
        ));
    }

    /**
     * Sorts the list's keys a window at a time and reads its entries by key, resuming within a window the caller kept.
     *
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function generateSortedBatches(
        ListQuerySpec $spec,
        StorageListOptions $options,
        ?int $maxRows,
    ): Generator {
        $keepsWindow = $options->bounds->keepsWindow();
        $cursor = $options->bounds->resumeAfter() ?? PageCursor::afterSorted(0);
        $window = $keepsWindow
            ? $cursor->window
            : null;
        $next = $cursor->next;
        $read = 0;

        while (true) {
            $firstBatch = $window === null;
            $remaining = $maxRows === null
                ? null
                : $maxRows - $read;
            if ($window === null || $next >= $window->count()) {
                $window = $this->nextWindow(
                    $spec,
                    $window,
                    $cursor,
                    $keepsWindow
                        ? null
                        : $remaining,
                );
                $next = 0;
            }
            if ($window === null) {
                return new FetchedBatch(
                    $read,
                    $cursor,
                );
            }
            // A hidden match may require more entries from the same sorted window.
            $keys = $window->keysFrom(
                $next,
                $firstBatch && $spec->filter?->isExact === true
                    ? $options->bounds->firstBatchSize($remaining ?? $window->count())
                    : $remaining,
            );
            $batch = yield from $this->sortedChunk(
                $spec,
                $options,
                $keys,
                $read,
                $keepsWindow
                    ? SortedPositions::within(
                        $window,
                        $keys,
                        $next,
                        $cursor->position,
                    )
                    : SortedPositions::counting($cursor->position),
            );
            $read += $batch->rows;

            if ($batch->hasMore || ($maxRows !== null && $read >= $maxRows)) {
                return new FetchedBatch(
                    $read,
                    self::resumeAfterSlice(
                        $batch,
                        $cursor,
                        $keepsWindow
                            ? $window
                            : null,
                        $next,
                    ),
                    $batch->hasMore,
                );
            }
            $cursor = $batch->cursor ?? $cursor;
            $next += count($keys);
        }
    }

    /**
     * Where the next slice resumes, inside the window this one reached even when it handed nothing over from it.
     */
    private static function resumeAfterSlice(
        FetchedBatch $batch,
        PageCursor $cursor,
        ?SortedWindow $window,
        int $next,
    ): PageCursor {
        if ($batch->cursor !== null) {
            return $batch->cursor;
        }

        // A window sorted only to learn that the list goes on is kept, rather than sorted again by the next slice.
        return $window === null
            ? $cursor
            : PageCursor::afterSorted(
                $cursor->position,
                $window,
                $next,
            );
    }

    /**
     * The window sorted at the cursor once the one before it is read through, or null when the list has no more.
     */
    private function nextWindow(
        ListQuerySpec $spec,
        ?SortedWindow $finished,
        PageCursor $cursor,
        ?int $wanted,
    ): ?SortedWindow {
        if ($finished?->reachesEnd() === true) {
            return null;
        }
        $window = $this->sortedReader->windowAt(
            $spec,
            $cursor->position,
            $wanted,
        );

        // Only statements that disagree about an entry sort the keys just read through again, from the same position.
        $isStalled = $finished !== null && $window->isSameAs($finished);

        return $window->count() === 0 || $isStalled
            ? null
            : $window;
    }

    /**
     * The entries of one run of sorted keys, handed over no further than what is left of the slice.
     *
     * @param list<int> $keys
     * @return Generator<int, FetchedEntry, mixed, FetchedBatch>
     */
    private function sortedChunk(
        ListQuerySpec $spec,
        StorageListOptions $options,
        array $keys,
        int $read,
        SortedPositions $positions,
    ): Generator {
        $limit = $options->bounds->limit();

        return yield from $this->rows->decodeSorted(
            new BatchedRows(
                $this->keyedRows->rowsOf(
                    $spec,
                    $keys,
                ),
                $options->bounds,
                $limit === null
                    ? null
                    : $limit - $read,
            ),
            $options->projection,
            $positions,
        );
    }
}
