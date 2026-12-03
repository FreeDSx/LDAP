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
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Admission\SearchResultGate;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\AttributeProjection;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerSearchTrait;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\StrippedEntryMatcher;
use FreeDSx\Ldap\Server\Clock\ClockInterface;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use Generator;

use function ceil;
use function iterator_count;

/**
 * Reads a VLV window by counting the list the identity can see, then reading it again only as far as the window.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class VlvListWalker
{
    use ServerSearchTrait;

    public function __construct(
        private ReadBackendInterface $backend,
        private StrippedEntryMatcher $strippedMatcher,
        private AccessControlInterface $accessControl,
        private Schema $schema,
        private HeldResponses $heldResponses,
        private ClockInterface $clock,
        private SearchLimits $limits = new SearchLimits(),
    ) {}

    /**
     * The window around the target, with both reads held to one deadline.
     *
     * @throws OperationException
     */
    public function walk(
        SearchRequest $request,
        ControlBag $controls,
        VlvRequest $vlv,
        TokenInterface $token,
    ): VlvWindow {
        $deadline = $this->deadlineFor($request);
        $gate = $this->gateFor(
            $request,
            $token,
        );
        $listSize = iterator_count($this->visibleEntries(
            $request,
            $controls,
            $gate,
            null,
        ));

        return $this->window(
            $this->visibleEntries(
                $request,
                $controls,
                $gate,
                $deadline,
            ),
            $vlv,
            $vlv->target->positionIn($listSize),
            $listSize,
            $this->effectiveLimit(
                $request->getSizeLimit(),
                $this->limits->maxSearchSize(),
            ),
        );
    }

    /**
     * @param Generator<Entry> $entries
     * @throws OperationException
     */
    private function window(
        Generator $entries,
        VlvRequest $vlv,
        int $target,
        int $listSize,
        int $sizeLimit,
    ): VlvWindow {
        $first = $vlv->firstPosition($target);
        $last = $vlv->lastPosition(
            $target,
            $listSize,
        );
        $isSizeLimited = $sizeLimit > 0 && $last - $first + 1 > $sizeLimit;
        $held = $this->heldResponses->start();

        return new VlvWindow(
            $this->collect(
                $entries,
                $held,
                $first,
                $isSizeLimited ? $first + $sizeLimit - 1 : $last,
            ),
            $target,
            $listSize,
            $isSizeLimited,
            $held,
        );
    }

    /**
     * The entries at the list positions from first to last.
     *
     * @param Generator<Entry> $entries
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
     * The entries the identity may see in list order, read only once the generator is first advanced.
     *
     * @return Generator<Entry>
     * @throws OperationException
     */
    private function visibleEntries(
        SearchRequest $request,
        ControlBag $controls,
        SearchResultGate $gate,
        ?float $deadline,
    ): Generator {
        $stream = $this->backend->search(
            $request,
            $this->subentryVisibility(
                $controls,
                $request,
            ),
            $controls,
            $this->limitsUntil($deadline),
        );

        foreach ($stream->entries() as $entry) {
            $visible = $gate->admit($entry);
            if ($visible !== null) {
                yield $visible;
            }
        }
    }

    private function gateFor(
        SearchRequest $request,
        TokenInterface $token,
    ): SearchResultGate {
        return SearchResultGate::forRequest(
            $this->accessControl,
            $this->strippedMatcher,
            AttributeProjection::forRequest(
                $request->getAttributes(),
                $request->getAttributesOnly(),
                $this->schema,
            ),
            $token,
            $request->getFilter(),
        );
    }

    private function deadlineFor(SearchRequest $request): ?float
    {
        $timeLimit = $this->effectiveLimit(
            $request->getTimeLimit(),
            $this->limits->maxSearchTimeLimit(),
        );

        return $timeLimit > 0
            ? $this->now() + $timeLimit
            : null;
    }

    /**
     * The limits for a read, given only the time left before the deadline.
     *
     * @throws OperationException
     */
    private function limitsUntil(?float $deadline): SearchLimits
    {
        if ($deadline === null) {
            return $this->limits;
        }
        $remaining = $deadline - $this->now();
        if ($remaining <= 0) {
            throw new OperationException(
                'Time limit exceeded.',
                ResultCode::TIME_LIMIT_EXCEEDED,
            );
        }

        return new SearchLimits(
            maxSearchTimeLimit: (int) ceil($remaining),
            maxSearchLookthrough: $this->limits->maxSearchLookthrough(),
            maxLinkedValues: $this->limits->maxLinkedValues(),
        );
    }

    private function now(): float
    {
        return (float) $this->clock->now()->format('U.u');
    }
}
