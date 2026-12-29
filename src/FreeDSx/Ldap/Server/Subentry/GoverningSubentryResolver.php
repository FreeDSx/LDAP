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

namespace FreeDSx\Ldap\Server\Subentry;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubtreeSpecificationParseException;
use FreeDSx\Ldap\Exception\UnreadableSubentryException;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\SearchReadOptions;
use FreeDSx\Ldap\Server\SearchLimits;
use Generator;
use SensitiveParameter;

use function iterator_to_array;
use function usort;

/**
 * Finds the subentries that govern an entry, or would govern one at a name no entry has. RFC 3672.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class GoverningSubentryResolver
{
    public function __construct(
        private ReadBackendInterface $backend,
        private SubtreeSpecificationEvaluator $evaluator,
        private AttributeTypeSpelling $spelling,
        private SubtreeSpecificationParser $parser = new SubtreeSpecificationParser(),
    ) {}

    /**
     * The subentries of the given object class covering the entry, at the nearest administrative point that has any.
     *
     * @return list<Entry>
     *
     * @throws UnreadableSubentryException
     * @throws OperationException
     */
    public function nearest(
        Entry $entry,
        string $objectClass,
    ): array {
        // The entry may itself be an administrative point.
        $covering = $this->coveringUnder(
            $entry,
            $objectClass,
            $entry,
        );

        if ($covering !== []) {
            return $covering;
        }

        for ($parent = $entry->getDn()->getParent(); $parent !== null; $parent = $parent->getParent()) {
            $covering = $this->coveringAt(
                $parent->normalize(),
                $objectClass,
                $entry,
            );

            if ($covering !== []) {
                return $covering;
            }
        }

        return [];
    }

    /**
     * The subentries of the given object class that would cover an entry at the DN, at the nearest point that has any.
     *
     * @return list<Entry>
     *
     * @throws UnreadableSubentryException
     * @throws OperationException
     */
    public function nearestForName(
        Dn $dn,
        string $objectClass,
    ): array {
        // The name is matched as stored, as a client may spell an attribute type by an alias or its OID.
        $position = $this->spelling->dn($dn);
        $placeholder = new Entry($position);
        $points = $this->pointsAbove(
            $position,
            $objectClass,
        );

        foreach ($points as $administrativePoint) {
            $covering = $this->coveringAt(
                $administrativePoint,
                $objectClass,
                $placeholder,
            );

            if ($covering !== []) {
                return $covering;
            }
        }

        return [];
    }

    /**
     * The parents of the class's subentries that the DN falls under, nearest first.
     *
     * @return list<Dn>
     *
     * @throws OperationException
     */
    private function pointsAbove(
        Dn $dn,
        string $objectClass,
    ): array {
        // Found from the subentries rather than the name's ancestry, as a client chooses how deep a name goes.
        $request = (new SearchRequest(
            Filters::and(
                Filters::equal(
                    AttributeTypeOid::NAME_OBJECT_CLASS,
                    $objectClass,
                ),
                Filters::equal(
                    AttributeTypeOid::NAME_OBJECT_CLASS,
                    ObjectClassOid::NAME_SUBENTRY,
                ),
            ),
            AttributeTypeOid::NAME_OBJECT_CLASS,
        ))
            ->base('')
            ->useSubtreeScope();
        $points = [];

        // Subentries are selected by the filter, so an indexed class term bounds the search rather than every subentry.
        $subentries = $this->searchSubentries(
            $request,
            SubentryVisibility::All,
        );

        foreach ($subentries as $subentry) {
            $point = $subentry->getDn()->getParent()?->normalize();

            if ($point !== null && $dn->isDescendantOf($point)) {
                $points[$point->toString()] = $point;
            }
        }

        usort(
            $points,
            static fn(
                Dn $a,
                Dn $b,
            ): int => $b->count() <=> $a->count(),
        );

        return $points;
    }

    /**
     * @return list<Entry>
     *
     * @throws UnreadableSubentryException
     * @throws OperationException
     */
    private function coveringAt(
        Dn $dn,
        string $objectClass,
        Entry $entry,
    ): array {
        $point = $this->backend->get($dn);

        return $point === null
            ? []
            : $this->coveringUnder(
                $point,
                $objectClass,
                $entry,
            );
    }

    /**
     * Every candidate under the point is parsed, as an unreadable one could be the one that covers the entry.
     *
     * @return list<Entry>
     *
     * @throws UnreadableSubentryException
     * @throws OperationException
     */
    private function coveringUnder(
        Entry $point,
        string $objectClass,
        Entry $entry,
    ): array {
        if (!$this->isAdministrativePoint($point)) {
            return [];
        }

        $administrativePoint = $point->getDn()->normalize();
        $covering = [];

        foreach ($this->subentriesUnder($administrativePoint) as $subentry) {
            if (!$this->isOfClass($subentry, $objectClass)) {
                continue;
            }

            if ($this->covers($subentry, $administrativePoint, $entry)) {
                $covering[] = $subentry;
            }
        }

        return $covering;
    }

    /**
     * @throws UnreadableSubentryException
     */
    private function covers(
        Entry $subentry,
        Dn $administrativePoint,
        Entry $entry,
    ): bool {
        $value = $subentry
            ->get(AttributeTypeOid::NAME_SUBTREE_SPECIFICATION)
            ?->firstValue();

        if ($value === null) {
            return false;
        }

        return $this->evaluator->covers(
            $this->parse(
                $subentry,
                $value,
            ),
            $administrativePoint,
            $entry,
        );
    }

    /**
     * @throws UnreadableSubentryException
     */
    private function parse(
        Entry $subentry,
        #[SensitiveParameter]
        string $value,
    ): SubtreeSpecification {
        try {
            return $this->parser->parse($value);
        } catch (SubtreeSpecificationParseException $e) {
            // Declining to guess: a stored value that cannot be read leaves the governing set undecidable.
            throw new UnreadableSubentryException(
                $subentry->getDn(),
                $e,
            );
        }
    }

    /**
     * @return list<Entry>
     *
     * @throws OperationException
     */
    private function subentriesUnder(Dn $administrativePoint): array
    {
        // RFC 3672 places subentries directly below the administrative point, so one level is enough.
        $request = (new SearchRequest(Filters::present(AttributeTypeOid::NAME_OBJECT_CLASS)))
            ->base($administrativePoint)
            ->useSingleLevelScope();

        try {
            /** @var list<Entry> $subentries */
            $subentries = iterator_to_array(
                $this->searchSubentries(
                    $request,
                    SubentryVisibility::Only,
                ),
                false,
            );
        } catch (OperationException $e) {
            // An entry still being added has nothing below it.
            if ($e->getCode() === ResultCode::NO_SUCH_OBJECT) {
                return [];
            }

            throw $e;
        }

        return $subentries;
    }

    /**
     * @return Generator<int, Entry, mixed, mixed>
     *
     * @throws OperationException
     */
    private function searchSubentries(
        SearchRequest $request,
        SubentryVisibility $visibility,
    ): Generator {
        // Not held to the client search limits, as the lookup is the server's own.
        return $this->backend->search(
            $request,
            $visibility,
            new ControlBag(),
            new SearchReadOptions(limits: new SearchLimits()),
        )->entries();
    }

    private function isAdministrativePoint(Entry $entry): bool
    {
        return ($entry->get(AttributeTypeOid::NAME_ADMINISTRATIVE_ROLE)?->getValues() ?? []) !== [];
    }

    private function isOfClass(
        Entry $subentry,
        string $objectClass,
    ): bool {
        return $subentry
            ->get(AttributeTypeOid::NAME_OBJECT_CLASS)
            ?->has(
                $objectClass,
                caseSensitive: false,
            ) === true;
    }
}
