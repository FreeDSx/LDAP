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
use FreeDSx\Ldap\Server\Backend\Storage\Filter\FilterEvaluatorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\LinkedLeafWitness;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\UndefinedCause;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageSlice;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchStreamBuilder;
use FreeDSx\Ldap\Server\Backend\Storage\Search\StorageListOptionsFactory;
use FreeDSx\Ldap\Server\SearchLimits;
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
        private FilterEvaluatorInterface $filterEvaluator,
        private EntryLocator $locator,
        private LinkedLeafWitness $linkedLeaves,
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
     * @throws OperationException
     */
    public function compare(
        Entry $entry,
        EqualityFilter $filter,
    ): bool {
        // RFC 4511 4.10: only compareTrue and compareFalse may report a match, so Undefined needs its own code.
        $this->assertComparable($filter);

        // A comparison is an equality assertion, so it answers through the same evaluation a filter would get.
        return $this->filterEvaluator->evaluate(
            $this->linkedLeaves->witness(
                $entry,
                $filter,
            ),
            $filter,
        );
    }

    /**
     * @throws OperationException
     */
    public function search(
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls = new ControlBag(),
        ?SearchLimits $effectiveLimits = null,
        ?PageSlice $slice = null,
    ): EntryStream {
        $baseDn = $request->getBaseDn() ?? new Dn('');
        $normBase = $baseDn->normalize();

        if ($request->getScope() === SearchRequest::SCOPE_BASE_OBJECT) {
            return $this->searchBaseObject(
                $normBase,
                $baseDn,
                $request,
                $subentries,
                $controls,
                $effectiveLimits,
            );
        }

        $this->assertSearchBaseExists(
            $normBase,
            $baseDn,
        );
        // Built first, so the absolute false still refuses an attribute selection any other filter would.
        $options = $this->listOptions->make(
            $request,
            $normBase,
            $controls,
            $subentries,
            $effectiveLimits,
            $slice,
        );
        if (Filters::isAbsoluteFalse($request->getFilter())) {
            return self::emptyStream();
        }

        return $this->searchStream->buildForList(
            $this->lister->list($options),
            $request,
            $effectiveLimits,
        );
    }

    /**
     * @throws OperationException
     */
    private function assertComparable(EqualityFilter $filter): void
    {
        $cause = $this->filterEvaluator->undefinedCause($filter);
        if ($cause === null) {
            return;
        }

        throw match ($cause) {
            UndefinedCause::UnrecognizedAttributeType => new OperationException(
                sprintf('Undefined attribute type: "%s".', $filter->getAttribute()),
                ResultCode::UNDEFINED_ATTRIBUTE_TYPE,
            ),
            UndefinedCause::InvalidAssertionValue => new OperationException(
                sprintf('The assertion value is not valid for attribute "%s".', $filter->getAttribute()),
                ResultCode::INVALID_ATTRIBUTE_SYNTAX,
            ),
        };
    }

    /**
     * A base scope search addresses one entry, so it bypasses the list options entirely.
     *
     * @throws OperationException
     */
    private function searchBaseObject(
        Dn $normBase,
        Dn $baseDn,
        SearchRequest $request,
        SubentryVisibility $subentries,
        ControlBag $controls,
        ?SearchLimits $effectiveLimits,
    ): EntryStream {
        $projection = $this->listOptions->projectionFor(
            $request,
            $effectiveLimits,
            $controls,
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
