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
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use SensitiveParameter;

use function iterator_to_array;

/**
 * Finds the subentries that govern an entry, by walking its ancestry for administrative points. RFC 3672.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class GoverningSubentryResolver
{
    public function __construct(
        private ReadBackendInterface $backend,
        private SubtreeSpecificationEvaluator $evaluator,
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
        // The entry may itself be an administrative point, so the walk starts at its own DN.
        for ($current = $entry->getDn(); $current !== null; $current = $current->getParent()) {
            $covering = $this->coveringAt(
                $current->normalize(),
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
     * Every candidate under the point is parsed, as an unreadable one could be the one that covers the entry.
     *
     * @return list<Entry>
     *
     * @throws UnreadableSubentryException
     * @throws OperationException
     */
    private function coveringAt(
        Dn $administrativePoint,
        string $objectClass,
        Entry $entry,
    ): array {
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
        $entry = $this->backend->get($administrativePoint);

        if ($entry === null || !$this->isAdministrativePoint($entry)) {
            return [];
        }

        // RFC 3672 places subentries directly below the administrative point, so one level is enough.
        $request = (new SearchRequest(Filters::present(AttributeTypeOid::NAME_OBJECT_CLASS)))
            ->base($administrativePoint)
            ->useSingleLevelScope();

        /** @var list<Entry> $subentries */
        $subentries = iterator_to_array(
            $this->backend->search(
                $request,
                SubentryVisibility::Only,
                new ControlBag(),
            )->entries(),
            false,
        );

        return $subentries;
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
