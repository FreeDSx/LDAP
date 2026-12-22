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

namespace FreeDSx\Ldap\Server\Backend;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Directory\EntryLocator;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\CompareEvaluator;
use FreeDSx\Ldap\Server\Backend\Storage\Link\GroupMembership;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchStreamBuilder;
use FreeDSx\Ldap\Server\Backend\Storage\Search\StorageListOptionsFactory;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Subentry\SubentryDetector;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;
use Generator;

/**
 * Answers reads over the storage contracts, applying the LDAP semantics storage knows nothing about.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class StorageReadBackend implements ReadBackendInterface
{
    public function __construct(
        private ReadEntryInterface $reader,
        private ListEntryInterface $lister,
        private SearchStreamBuilder $searchStream,
        private StorageListOptionsFactory $listOptions,
        private EntryLocator $locator,
        private CompareEvaluator $comparer,
        private GroupMembership $membership,
    ) {}

    public function get(
        Dn $dn,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry {
        return $this->reader->find(
            $dn->normalize(),
            $projection,
        );
    }

    /**
     * @throws OperationException
     */
    public function getOrFail(
        Dn $dn,
        EntryProjection $projection = new EntryProjection(),
    ): Entry {
        return $this->get(
            $dn,
            $projection,
        ) ?? $this->locator->throwNoSuchObject($dn);
    }

    /**
     * @param array<string, true> $withheld
     *
     * @throws OperationException
     */
    public function compare(
        Entry $entry,
        EqualityFilter $filter,
        array $withheld = [],
    ): bool {
        return $this->comparer->matches(
            $entry,
            $filter,
            $withheld,
        );
    }

    /**
     * @throws OperationException
     */
    public function isGroupMember(
        Dn $member,
        Entry $group,
        string $memberAttribute,
    ): bool {
        return $this->membership->isMember(
            $member,
            $group,
            $memberAttribute,
        );
    }

    /**
     * @throws OperationException
     */
    public function search(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls = new ControlBag(),
        SearchReadOptions $read = new SearchReadOptions(),
    ): EntryStream {
        if ($request->getScope() === SearchRequest::SCOPE_BASE_OBJECT) {
            return $this->searchBaseObject(
                $request,
                $subentries,
                $controls,
                $read,
            );
        }
        $options = $this->listOptionsFor(
            $request,
            $subentries,
            $controls,
            $read,
        );

        if (Filters::isAbsoluteFalse($request->getFilter())) {
            return self::emptyStream();
        }

        return $this->searchStream->buildForList(
            $this->lister->list($options),
            $request,
            $read,
        );
    }

    /**
     * @throws OperationException
     */
    public function countMatches(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls = new ControlBag(),
        SearchReadOptions $read = new SearchReadOptions(),
    ): ?int {
        $options = $this->countedListOptions(
            $request,
            $subentries,
            $controls,
            $read,
        );
        if ($options === null) {
            return null;
        }
        if (Filters::isAbsoluteFalse($request->getFilter())) {
            return 0;
        }
        $count = $this->lister->countListed($options);
        $lookthrough = $options->bounds->lookthroughLimit;

        // A list past the lookthrough limit is refused however it is read, as a walk of it would be.
        if ($count !== null && $lookthrough > 0 && $count > $lookthrough) {
            throw new OperationException(
                'Administrative limit exceeded.',
                ResultCode::ADMIN_LIMIT_EXCEEDED,
            );
        }

        return $count;
    }

    /**
     * @throws OperationException
     */
    public function countAhead(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls,
        string $assertion,
        SearchReadOptions $read = new SearchReadOptions(),
    ): ?int {
        $options = $this->countedListOptions(
            $request,
            $subentries,
            $controls,
            $read,
        );
        if ($options === null) {
            return null;
        }
        if (Filters::isAbsoluteFalse($request->getFilter())) {
            return 0;
        }

        return $this->lister->countAhead(
            $options,
            $assertion,
        );
    }

    /**
     * The options for the list a count reads, or null for a base search naming one entry rather than a list.
     *
     * @throws OperationException
     */
    private function countedListOptions(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls,
        SearchReadOptions $read,
    ): ?StorageListOptions {
        if ($request->getScope() === SearchRequest::SCOPE_BASE_OBJECT) {
            return null;
        }

        // A count reads the whole list, whatever piece or derived attributes a search would ask for.
        return $this->listOptionsFor(
            $request,
            $subentries,
            $controls,
            new SearchReadOptions(limits: $read->limits),
        );
    }

    /**
     * A base scope search addresses one entry, so it bypasses the list options entirely.
     *
     * @throws OperationException
     */
    private function searchBaseObject(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls,
        SearchReadOptions $read,
    ): EntryStream {
        $baseDn = $request->getBaseDn() ?? new Dn('');
        $normBase = $baseDn->normalize();
        $projection = $this->listOptions->projectionFor(
            $request,
            $controls,
            $read,
        );
        $entry = $this->reader->find(
            $normBase,
            $subentries === SubentryVisibility::All
                ? $projection
                : $projection->including(AttributeTypeOid::NAME_OBJECT_CLASS),
        );

        if ($entry === null) {
            $this->locator->throwNoSuchObject($baseDn);
        }

        // RFC 3672 §3: an entry the control makes non-visible is not returned.
        if (!SubentryDetector::isVisibleUnder($entry, $subentries)) {
            return self::emptyStream();
        }

        return $this->searchStream->buildForBaseObject(
            $entry,
            $request,
            $read->attributes->includesDerived(),
        );
    }

    /**
     * The options for a list below the base, built before any absolute false so it refuses what any other filter would.
     *
     * @throws OperationException
     */
    private function listOptionsFor(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls,
        SearchReadOptions $read,
    ): StorageListOptions {
        $baseDn = $request->getBaseDn() ?? new Dn('');
        $normBase = $baseDn->normalize();
        $this->assertSearchBaseExists(
            $normBase,
            $baseDn,
        );

        return $this->listOptions->make(
            $request,
            $normBase,
            $controls,
            $subentries,
            $read,
        );
    }

    private static function emptyStream(): EntryStream
    {
        return EntryStream::of((static function (): Generator {
            yield from [];

            return null;
        })());
    }

    /**
     * The RootDSE is an empty base, and is answered elsewhere.
     *
     * @throws OperationException
     */
    private function assertSearchBaseExists(
        Dn $normBase,
        Dn $baseDn,
    ): void {
        if ($normBase->toString() === '') {
            return;
        }

        if (!$this->reader->exists($normBase)) {
            $this->locator->throwNoSuchObject($baseDn);
        }
    }
}
