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

namespace FreeDSx\Ldap\Server\Backend\Storage\Search;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Search\Filter\FilterAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDescription;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkWindow;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ListScope;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\Server\Subentry\SubentryVisibility;

use function array_keys;
use function array_map;
use function in_array;
use function min;
use function reset;
use function strtolower;

/**
 * Turns a search request into the storage-level options that answer it.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class StorageListOptionsFactory
{
    use DerivedAttributeTrait;

    public function __construct(
        private Schema $schema,
        private SearchLimits $limits = new SearchLimits(),
        private LinkedAttributes $linked = new LinkedAttributes(new Schema()),
        private NamingContextRegistry $reservedContexts = new NamingContextRegistry([]),
    ) {}

    /**
     * @param SearchReadOptions $read Limits left unset fall back to the ones this factory was configured with.
     */
    public function make(
        SearchRequest $request,
        Dn $baseDn,
        ControlBag $controls,
        SubentryVisibility $subentries,
        SearchReadOptions $read = new SearchReadOptions(),
    ): StorageListOptions {
        $limits = $read->limits ?? $this->limits;
        $timeLimit = $this->effectiveLimit(
            $request->getTimeLimit(),
            $limits->maxSearchTimeLimit(),
        );

        return new StorageListOptions(
            scope: new ListScope(
                baseDn: $baseDn,
                subtree: $request->getScope() === SearchRequest::SCOPE_WHOLE_SUBTREE,
                subentries: $subentries,
                excludedSuffixes: $this->reservedContexts->serverInternalBelow($baseDn),
            ),
            filter: $request->getFilter(),
            projection: $this->projectionFor(
                $request,
                $controls,
                $read,
            ),
            sortKeys: $this->sortKeysOf($controls),
            dnOnlyWhenMatched: $read->attributes === SearchAttributes::DNsOnly,
            bounds: new ReadBounds(
                deadline: $read->slice->deadline ?? ($timeLimit > 0
                    ? microtime(true) + $timeLimit
                    : null),
                lookthroughLimit: $limits->maxSearchLookthrough(),
                slice: $read->slice,
                signal: $read->signal,
                sizeHint: $read->withSizeHint
                    ? $this->effectiveLimit(
                        $request->getSizeLimit(),
                        $limits->maxSearchSize(),
                    )
                    : 0,
            ),
        );
    }

    /**
     * What each entry the request reads materializes, which a base object read needs without the rest of the options.
     *
     * @param SearchReadOptions $read Limits left unset fall back to the ones this factory was configured with.
     */
    public function projectionFor(
        SearchRequest $request,
        ControlBag $controls = new ControlBag(),
        SearchReadOptions $read = new SearchReadOptions(),
    ): EntryProjection {
        $typedownKeys = $this->typedownKeysOf($controls);

        return new EntryProjection(
            attributes: $this->materializedAttributes(
                $request,
                $typedownKeys,
            ),
            linkCap: EntryProjection::linkCapFor(($read->limits ?? $this->limits)->maxLinkedValues()),
            withHasSubordinates: $read->attributes->includesDerived() && $this->wantsHasSubordinates($request),
            windows: $this->linkWindows($request),
            backlinks: $this->linked
                ->backlinks()
                ->selectedBy([...$request->getAttributes(), ...$typedownKeys]),
        );
    }

    /**
     * A VLV typedown compares the primary sort key of every entry in the list, whether or not the request returns it.
     *
     * @return list<Attribute>
     */
    private function typedownKeysOf(ControlBag $controls): array
    {
        $vlv = $controls->get(Control::OID_VLV);
        if (!$vlv instanceof VlvControl || $vlv->getAssertion() === null) {
            return [];
        }
        $sortKeys = $this->sortKeysOf($controls);
        $primaryKey = reset($sortKeys);

        return $primaryKey === false
            ? []
            : [new Attribute($primaryKey->getAttribute())];
    }

    /**
     * The slices the request asks for.
     *
     * @return array<string, LinkWindow>
     *
     * @throws OperationException when a range names a slice that cannot be served
     */
    private function linkWindows(SearchRequest $request): array
    {
        $windows = [];

        foreach ($request->getAttributes() as $attribute) {
            foreach ($attribute->getOptions() as $option) {
                $window = LinkWindow::fromOption($option);

                if ($window === null) {
                    continue;
                }
                $name = self::slicedDescriptionOf($attribute);

                // Only values held apart from the entry can be handed over a slice at a time.
                if (!$this->linked->heldApart(new Attribute($name))) {
                    throw new OperationException(
                        sprintf('The attribute "%s" is not one this server ranges.', $name),
                        ResultCode::UNWILLING_TO_PERFORM,
                    );
                }

                $windows[$name] = $window;
            }
        }

        return $windows;
    }

    /**
     * The description a slice is asked of, which is the requested one without the range naming the slice.
     */
    private static function slicedDescriptionOf(Attribute $attribute): string
    {
        $described = new Attribute($attribute->getName());

        foreach ($attribute->getOptions() as $option) {
            if (!$option->isRange()) {
                $described->getOptions()->add($option);
            }
        }

        return LinkDescription::of($described);
    }

    /**
     * A backend that can answer this alongside the row saves the per-entry lookup the resolver would otherwise make.
     */
    private function wantsHasSubordinates(SearchRequest $request): bool
    {
        return self::requestsDerivedType(
            $request->getAttributes(),
            AttributeTypeOid::NAME_HAS_SUBORDINATES,
        );
    }

    /**
     * The smaller of the requested and server limits, where zero on either side means unbounded.
     */
    private function effectiveLimit(
        int $requestLimit,
        int $serverMax,
    ): int {
        if ($serverMax === 0) {
            return $requestLimit;
        }

        if ($requestLimit === 0) {
            return $serverMax;
        }

        return min(
            $requestLimit,
            $serverMax,
        );
    }

    /**
     * Whether the selection is open ended, either by naming a wildcard or by naming nothing at all.
     *
     * @param array<string> $names
     */
    private function wantsEveryAttribute(array $names): bool
    {
        return $names === []
            || in_array(SearchRequest::ATTRIBUTES_ALL_USER, $names, true)
            || in_array(SearchRequest::ATTRIBUTES_ALL_OPERATIONAL, $names, true);
    }

    /**
     * @return array<SortKey>
     */
    private function sortKeysOf(ControlBag $controls): array
    {
        $sortingControl = $controls->get(Control::OID_SORTING);

        return $sortingControl instanceof SortingControl
            ? $sortingControl->getSortKeys()
            : [];
    }

    /**
     * Base attribute names storage must materialize (requested, filtered or typed down on), or null for all of them.
     *
     * @param list<Attribute> $typedownKeys
     * @return list<string>|null
     */
    private function materializedAttributes(
        SearchRequest $request,
        array $typedownKeys,
    ): ?array {
        $names = array_map(
            static fn(Attribute $attribute): string => strtolower($attribute->getName()),
            $request->getAttributes(),
        );

        if ($this->wantsEveryAttribute($names)) {
            return null;
        }

        $filterAttributes = FilterAttributes::referenced($request->getFilter());
        if ($filterAttributes === null) {
            return null;
        }

        $typedDown = array_map(
            static fn(Attribute $attribute): string => strtolower($attribute->getName()),
            $typedownKeys,
        );
        $materialized = [];

        foreach ([...$names, ...$filterAttributes, ...$typedDown] as $name) {
            if ($name === SearchRequest::ATTRIBUTES_NONE) {
                continue;
            }

            // Values of a subtype are stored under their own name, so nothing narrower than everything is safe.
            if ($this->schema->hasSubtypes($name)) {
                return null;
            }
            $materialized[$name] = true;

            // A type may be asked for by its OID or any of its names, while it is stored under just one of them.
            foreach ($this->schema->getAttributeType($name)->names ?? [] as $alias) {
                $materialized[strtolower($alias)] = true;
            }
        }

        return array_keys($materialized);
    }
}
