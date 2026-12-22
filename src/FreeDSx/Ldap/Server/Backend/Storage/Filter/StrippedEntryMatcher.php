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

namespace FreeDSx\Ldap\Server\Backend\Storage\Filter;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Search\Filter\FilterAttributes;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;
use WeakMap;

/**
 * Tells whether withholding an attribute can change a filter's answer, and judges an entry again when it did.
 *
 * @internal
 */
class StrippedEntryMatcher
{
    use DerivedAttributeTrait;

    /**
     * Bounds the removed types remembered per filter, since stored attribute names are arbitrary.
     */
    private const MAX_REMEMBERED_CONCERNS = 256;

    /**
     * @var WeakMap<FilterInterface, FilterReadSet>
     */
    private WeakMap $readSets;

    public function __construct(
        private readonly FilterEvaluatorInterface $evaluator,
        private readonly Schema $schema,
        private readonly LinkedAttributes $linked,
        private readonly LinkedLeafWitness $linkedLeaves,
    ) {
        $this->readSets = new WeakMap();
    }

    /**
     * Whether withholding a lowercased base type can change what the filter answers.
     */
    public function concerns(
        FilterInterface $filter,
        string $type,
    ): bool {
        $readSet = $this->readSetOf($filter);

        return $readSet->types === null
            || $readSet->concerns->for($type);
    }

    /**
     * The lowercased linked types the filter names, which an entry may match on without carrying their values.
     *
     * @return list<string>
     */
    public function linkedTypes(FilterInterface $filter): array
    {
        return $this->readSetOf($filter)->linked;
    }

    /**
     * Whether an entry that matched the filter still does without the types access control withheld from it.
     *
     * @param array<string, true> $withheld Lowercased base types the filter reads that may not be read on the entry.
     */
    public function stillMatches(
        Entry $entry,
        array $withheld,
        FilterInterface $filter,
    ): bool {
        $readable = [];

        foreach ($entry->getAttributes() as $attribute) {
            if (!isset($withheld[Attribute::normalizeName($attribute->getName())])) {
                $readable[] = $attribute;
            }
        }

        // Linked values the entry does not carry still count, unless their type is withheld too.
        return $this->evaluator->evaluate(
            $this->linkedLeaves->witness(
                Entry::raw(
                    $entry->getDn(),
                    $readable,
                ),
                $filter,
                $withheld,
            ),
            $filter,
        );
    }

    public function readsConfidentialType(FilterInterface $filter): bool
    {
        foreach ($this->readSetOf($filter)->types ?? [] as $type) {
            if ($this->schema->isConfidential($type)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The types the filter reads when each is stored on the entry under its own name, or null when any one is not.
     *
     * @return ?list<string>
     */
    public function plainStoredTypes(FilterInterface $filter): ?array
    {
        $readSet = $this->readSetOf($filter);
        if ($readSet->types === null || $readSet->linked !== []) {
            return null;
        }

        foreach ($readSet->types as $type) {
            if (!$this->isStoredPlainly($type)) {
                return null;
            }
        }

        return $readSet->types;
    }

    /**
     * A derived type is matched on values computed apart from storage, and a supertype on its subtypes' values too.
     */
    private function isStoredPlainly(string $type): bool
    {
        return $this->schema->getAttributeType($type) !== null
            && !self::describesAnyDerivedAttribute($type)
            && !$this->schema->hasSubtypes($type);
    }

    private function readSetOf(FilterInterface $filter): FilterReadSet
    {
        return $this->readSets[$filter] ??= $this->newReadSet($filter);
    }

    private function newReadSet(FilterInterface $filter): FilterReadSet
    {
        $types = FilterAttributes::referenced($filter);
        $linked = [];

        foreach ($types ?? [] as $type) {
            foreach ($this->linked->heldApartUnder($type) as $heldType) {
                $linked[$heldType] = true;
            }
        }

        return new FilterReadSet(
            $types,
            array_keys($linked),
            new BoundedMemo(
                self::MAX_REMEMBERED_CONCERNS,
                MemoScope::Request,
                fn(string $type): bool => $this->isRead(
                    $types,
                    $type,
                ),
            ),
        );
    }

    /**
     * Whether the filter reads the type, directly or as a subtype of one it names.
     *
     * @param list<string>|null $types
     */
    private function isRead(
        ?array $types,
        string $type,
    ): bool {
        foreach ($types ?? [] as $readType) {
            if ($type === $readType || $this->schema->isTypeOrSubtypeOf($type, $readType)) {
                return true;
            }
        }

        return false;
    }
}
