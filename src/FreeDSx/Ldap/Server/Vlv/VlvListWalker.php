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

namespace FreeDSx\Ldap\Server\Vlv;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Entries;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGate;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search\ServerSearchTrait;
use FreeDSx\Ldap\Schema\Matching\PreparedAssertionInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Support\SortKeyComparator;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\ReadDeadline;
use FreeDSx\Ldap\Server\SearchLimits;
use Generator;

use function iterator_count;

/**
 * Reads a VLV window by walking the list the identity can see.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class VlvListWalker
{
    use ServerSearchTrait;

    public function __construct(
        private ReadBackendInterface $backend,
        private HeldResponses $heldResponses,
        private SortKeyComparator $comparator,
        private SearchLimits $limits = new SearchLimits(),
    ) {}

    /**
     * Counts the list the identity can see, then reads it again only as far as the window.
     *
     * @throws OperationException
     */
    public function walk(
        SearchRequest $request,
        ControlBag $controls,
        VlvRequest $vlv,
        SearchResultGate $gate,
        ReadDeadline $deadline,
        LdapMessageRequest $answering,
    ): VlvWindow {
        [$listSize, $target] = $this->locate(
            $this->visibleEntries(
                $request,
                $controls,
                $gate,
                $deadline,
            ),
            $vlv->target,
            $gate,
        );

        return $this->window(
            $this->visibleEntries(
                $request,
                $controls,
                $gate,
                $deadline,
            ),
            $vlv->spanAround(
                $target,
                $listSize,
                $this->sizeLimitFor($request),
            ),
            $target,
            $listSize,
            $answering,
        );
    }

    private function sizeLimitFor(SearchRequest $request): int
    {
        return $this->effectiveLimit(
            $request->getSizeLimit(),
            $this->limits->maxSearchSize(),
        );
    }

    /**
     * The size of the list and the target's position in it.
     *
     * @param Generator<Entry, Entry> $entries
     * @return array{int, int}
     * @throws OperationException
     */
    private function locate(
        Generator $entries,
        OffsetTarget|ValueTarget $target,
        SearchResultGate $gate,
    ): array {
        if ($target instanceof OffsetTarget) {
            $listSize = iterator_count($entries);

            return [
                $listSize,
                $target->positionIn($listSize),
            ];
        }
        $listSize = 0;
        $reachedAt = null;
        $assertion = $this->comparator->prepare(
            $target->primaryKey,
            $target->assertion,
        );

        foreach ($entries as $raw => $visible) {
            $listSize++;

            if ($reachedAt === null && $this->reaches($target, $assertion, $raw, $gate)) {
                $reachedAt = $listSize;
            }
        }

        return [
            $listSize,
            $reachedAt ?? $listSize + 1,
        ];
    }

    /**
     * An unreadable or concealed primary key reads as absent on the entry.
     */
    private function reaches(
        ValueTarget $target,
        PreparedAssertionInterface $assertion,
        Entry $raw,
        SearchResultGate $gate,
    ): bool {
        $attribute = $target->primaryKey->getAttribute();
        $isReadable = !$target->isConcealed && $gate->mayRead(
            $raw,
            $attribute,
        );
        $values = $isReadable
            ? $this->comparator->valuesOf(
                $raw,
                $attribute,
            )
            : [];

        return $this->comparator->reaches(
            $values,
            $target->primaryKey,
            $assertion,
        );
    }

    /**
     * @param Generator<Entry, Entry> $entries
     * @throws OperationException
     */
    private function window(
        Generator $entries,
        WindowSpan $span,
        int $target,
        int $listSize,
        LdapMessageRequest $answering,
    ): VlvWindow {
        $held = $this->heldResponses->start($answering);

        return new VlvWindow(
            $this->collect(
                $entries,
                $held,
                $span->first,
                $span->last,
            ),
            $target,
            $listSize,
            $span->isSizeLimited,
            $held,
        );
    }

    /**
     * The entries at the list positions from first to last.
     *
     * @param Generator<Entry, Entry> $entries
     * @throws OperationException
     */
    private function collect(
        Generator $entries,
        HeldResponse $held,
        int $first,
        int $last,
    ): Entries {
        if ($last < $first) {
            return new Entries();
        }
        $kept = [];
        $position = 0;

        foreach ($entries as $entry) {
            if (++$position < $first) {
                continue;
            }
            if (!$held->hold($entry)) {
                $held->refuse($entry);
            }
            $kept[] = $entry;

            if ($position >= $last) {
                break;
            }
        }

        return new Entries(...$kept);
    }

    /**
     * The entries the identity may see in list order, keyed by the stored entry and read lazily.
     *
     * @return Generator<Entry, Entry>
     * @throws OperationException
     */
    private function visibleEntries(
        SearchRequest $request,
        ControlBag $controls,
        SearchResultGate $gate,
        ReadDeadline $deadline,
    ): Generator {
        $stream = $this->backend->search(
            $request,
            $this->subentryVisibility(
                $controls,
                $request,
            ),
            $controls,
            new SearchReadOptions(
                limits: $deadline->limitsLeft($this->limits),
                // The size limit applies to the returned window, which can start anywhere in the list.
                withSizeHint: false,
            ),
        );

        foreach ($stream->entries() as $entry) {
            $visible = $gate->admit($entry);
            if ($visible !== null) {
                yield $entry => $visible;
            }
        }
    }
}
