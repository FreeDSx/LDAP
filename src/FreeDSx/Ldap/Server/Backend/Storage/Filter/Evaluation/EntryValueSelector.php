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

namespace FreeDSx\Ldap\Server\Backend\Storage\Filter\Evaluation;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedResolver;
use FreeDSx\Ldap\Server\Utility\Memo\BoundedMemo;
use FreeDSx\Ldap\Server\Utility\Memo\MemoScope;

use function array_filter;
use function array_map;
use function array_merge;
use function array_push;
use function is_array;
use function str_contains;
use function strcasecmp;
use function strtolower;

/**
 * The values of an entry that an assertion on an attribute description must be tested against.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryValueSelector
{
    use DerivedAttributeTrait;

    private const MAX_REMEMBERED_DESCRIPTIONS = 1024;

    /**
     * How each description selects values: the derived attribute it names, the type names it covers, or false when its
     * options are matched per attribute.
     *
     * @var BoundedMemo<string, string|array<string, true>|false>
     */
    private BoundedMemo $selections;

    public function __construct(
        private Schema $schema,
        private DerivedResolver $derivedResolver,
    ) {
        $this->selections = new BoundedMemo(
            self::MAX_REMEMBERED_DESCRIPTIONS,
            MemoScope::Process,
            $this->selectionOf(...),
        );
    }

    /**
     * Every value an assertion on this description must be tested against.
     *
     * RFC 4512 2.5.2.1 makes an assertion cover every description whose type descends from the asserted one and
     * whose options include the asserted ones.
     *
     * @return array<string>
     */
    public function select(
        FilterEvaluation $evaluation,
        string $description,
    ): array {
        $selection = $this->selections->for($description);

        if (is_array($selection)) {
            return $this->valuesUnderTypes(
                $evaluation->entry,
                $selection,
            );
        }

        if ($selection === false) {
            return $this->valuesUnderDescription(
                $evaluation->entry,
                $description,
            );
        }

        return [
            $this->derivedResolver->resolve(
                $selection,
                $evaluation->entry,
            ),
        ];
    }

    /**
     * Every value the entry stores, for an extensible match that names no type.
     *
     * @return array<string>
     */
    public function allValues(FilterEvaluation $evaluation): array
    {
        $values = [];

        foreach ($evaluation->entry->getAttributes() as $attribute) {
            array_push(
                $values,
                ...$attribute->getValues(),
            );
        }

        return $values;
    }

    /**
     * Collects attribute values from all RDN components of the entry's DN.
     *
     * @return array<string>
     */
    public function dnValues(
        FilterEvaluation $evaluation,
        ?string $description,
    ): array {
        $components = array_merge(
            ...array_map(
                fn($rdn) => $rdn->getAll(),
                $evaluation->entry->getDn()->toArray(),
            ),
        );

        if ($description !== null) {
            $components = array_filter(
                $components,
                fn($component) => strcasecmp(
                    $component->getName(),
                    $description,
                ) === 0,
            );
        }

        // RDN values carry their escaping, which is a property of the DN string rather than of the value asserted.
        return array_map(
            fn($component) => Rdn::unescape($component->getValue()),
            $components,
        );
    }

    /**
     * @return string|array<string, true>|false
     */
    private function selectionOf(string $description): string|array|false
    {
        // The filter may spell the type as a name or an OID, so it is canonicalized before being resolved.
        $derivedName = self::derivedTypeName($description);

        if ($derivedName !== null) {
            return $derivedName;
        }

        $hasOptions = str_contains(
            $description,
            ';',
        );

        // With no options asserted, one set of type names answers for every stored attribute.
        return $hasOptions
            ? false
            : $this->schema->typeAndSubtypeNames($description);
    }

    /**
     * @param array<string, true> $names Lowercased type names and OIDs.
     * @return array<string>
     */
    private function valuesUnderTypes(
        Entry $entry,
        array $names,
    ): array {
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            if (isset($names[strtolower($attribute->getName())])) {
                array_push(
                    $values,
                    ...$attribute->getValues(),
                );
            }
        }

        return $values;
    }

    /**
     * @return array<string>
     */
    private function valuesUnderDescription(
        Entry $entry,
        string $description,
    ): array {
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            $isSubtype = $this->schema->isDescriptionSubtypeOf(
                $attribute->getDescription(),
                $description,
            );

            if ($isSubtype) {
                array_push(
                    $values,
                    ...$attribute->getValues(),
                );
            }
        }

        return $values;
    }
}
