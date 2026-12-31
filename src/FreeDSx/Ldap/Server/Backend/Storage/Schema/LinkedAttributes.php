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

namespace FreeDSx\Ldap\Server\Backend\Storage\Schema;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeUsage;
use FreeDSx\Ldap\Schema\Definition\ObjectClass;
use FreeDSx\Ldap\Schema\Definition\ObjectClassType;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\ObjectClassChain;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDescription;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkTarget;

use function array_fill_keys;
use function array_keys;
use function array_map;
use function array_values;
use function count;
use function implode;
use function sort;
use function sprintf;
use function strtolower;

/**
 * The attribute types whose values name entries, which a store keeps as links rather than in the entry itself.
 *
 * @internal used by the PDO write path, hydration and filter translators
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class LinkedAttributes
{
    /**
     * Distinct object class sets remembered at once, which bounds what holders with arbitrary classes can grow.
     */
    private const MAX_MEMOIZED_CLASS_SETS = 512;

    /**
     * Lowercased names, each mapped to whether its values carry an optional uid.
     *
     * Note: resolved on first use since the schema is fixed after startup.
     *
     * @var array<string, bool>|null
     */
    private ?array $names = null;

    private ?Backlinks $reversed = null;

    /**
     * The types a back-link counts, keyed by the holder's sorted lowercased object classes.
     *
     * @var array<string, array<string, true>>
     */
    private array $backlinkedByClasses = [];

    public function __construct(private readonly Schema $schema) {}

    /**
     * Whether the attribute is stored as links, each description apart from the others of its type.
     */
    public function links(Attribute $attribute): bool
    {
        // A range names part of a read, never a description values are kept under.
        return isset($this->resolved()[Attribute::normalizeName($attribute->getName())])
            && !self::isRanged($attribute);
    }

    /**
     * @return list<string>
     */
    public function names(): array
    {
        return array_keys($this->resolved());
    }

    /**
     * Whether the attribute is the reverse of a linked one.
     */
    public function isBacklink(Attribute $attribute): bool
    {
        if ($attribute->hasOptions()) {
            return false;
        }

        return $this->linkedBy($attribute->getName()) !== null;
    }

    /**
     * The linked attribute a back-link reverses. Null when it reverses none.
     */
    public function linkedBy(string $name): ?string
    {
        return $this->backlinks()->linkedBy($name);
    }

    /**
     * Which attributes reverse which linked ones.
     */
    public function backlinks(): Backlinks
    {
        return $this->reversed ??= $this->resolveBacklinks();
    }

    /**
     * The lowercased names of the linked types whose values in the holder its targets' back-links count.
     *
     * @return array<string, true>
     */
    public function backlinkedTypes(Entry $holder): array
    {
        if ($this->isEmpty()) {
            return [];
        }
        $classes = array_map(
            strtolower(...),
            $holder->get('objectClass')?->getValues() ?? [],
        );
        sort($classes);
        $key = implode(
            "\0",
            $classes,
        );

        if (count($this->backlinkedByClasses) >= self::MAX_MEMOIZED_CLASS_SETS) {
            $this->backlinkedByClasses = [];
        }

        return $this->backlinkedByClasses[$key] ??= $this->resolveBacklinkedTypes($holder);
    }

    /**
     * Whether the holder's values under the description are counted by the back-links of the entries they name.
     */
    public function isBacklinkedBy(
        Entry $holder,
        string $description,
    ): bool {
        [$type] = LinkDescription::stored(LinkDescription::normalized($description));

        return isset($this->backlinkedTypes($holder)[$type]);
    }

    /**
     * The structural classes whose values of the type are back-linked, or null for any class.
     *
     * @return list<string>|null
     */
    public function holderClassesOf(string $type): ?array
    {
        $definition = $this->schema->getAttributeType($type);

        if ($definition === null) {
            return [];
        }
        if ($definition->usage !== AttributeUsage::UserApplications) {
            return null;
        }
        $classes = [];

        foreach ($this->schema->getObjectClasses() as $class) {
            $isHolder = $class->type === ObjectClassType::StructuralClass
                && self::isCountedUnder(
                    $definition,
                    $this->allowedByChainOf($class),
                );

            if ($isHolder) {
                $classes[] = $class->names[0] ?? $class->oid;
            }
        }

        return $classes;
    }

    /**
     * The name a linked attribute or back-link is returned under: its type's primary name, followed by any options.
     */
    public function primaryName(string $name): string
    {
        [$type, $options] = LinkDescription::stored($name);

        return LinkDescription::fromStored(
            $this->schema->getAttributeType($type)?->primaryName() ?? $type,
            $options,
        );
    }

    /**
     * Whether a linked attribute's values may carry a uid after the name they link, as Name and Optional UID values do.
     */
    public function carriesUid(string $name): bool
    {
        return $this->resolved()[Attribute::normalizeName($name)] ?? false;
    }

    /**
     * The entry a value of the attribute names, with any uid its values carry split off.
     */
    public function targetOf(
        string $name,
        string $value,
    ): LinkTarget {
        return LinkTarget::of(
            $value,
            $this->carriesUid($name),
        );
    }

    /**
     * The values asked about, each resolved to the link it names once rather than for every entry asked.
     *
     * @param list<string> $values
     */
    public function askedLinks(
        string $name,
        array $values,
    ): AskedLinks {
        $asked = [];

        foreach ($values as $value) {
            $asked[] = [
                $this->targetOf(
                    $name,
                    $value,
                ),
                $value,
            ];
        }

        return AskedLinks::of($asked);
    }

    /**
     * Whether values live in the link table rather than on the entry.
     */
    public function heldApart(Attribute $attribute): bool
    {
        return $this->links($attribute)
            || $this->isBacklink($attribute);
    }

    /**
     * Normalized linked and back-link descriptions covered by an attribute description, each carrying its options.
     *
     * @return list<string>
     */
    public function heldApartUnder(string $attributeDescription): array
    {
        if ($this->isEmpty()) {
            return [];
        }
        $attribute = new Attribute($attributeDescription);
        $options = $attribute->hasOptions()
            ? ';' . $attribute->getOptions()->toString(true)
            : '';
        $candidates = $this->schema->typeAndSubtypePrimaryNames($attribute->getName());

        if ($candidates === []) {
            $candidates = [Attribute::normalizeName($this->schema->canonicalAttributeName($attribute->getName()))];
        }
        $held = [];

        foreach ($candidates as $candidate) {
            if ($this->heldApart(new Attribute($candidate . $options))) {
                $held[$candidate . $options] = true;
            }
        }

        return array_keys($held);
    }

    /**
     * Refuses a schema no store could keep: removing an entry removes every link naming it, which would leave an
     * object class without an attribute it requires.
     *
     * @throws RuntimeException when an object class requires a linked attribute
     */
    public function assertNoneRequired(): void
    {
        foreach ($this->schema->getObjectClasses() as $objectClass) {
            $this->assertNoneRequiredBy($objectClass);
        }
    }

    /**
     * @throws RuntimeException when the object class requires a linked attribute
     */
    public function assertNoneRequiredBy(ObjectClass $objectClass): void
    {
        foreach ($objectClass->must as $nameOrOid) {
            $name = $this->schema->canonicalAttributeName($nameOrOid);

            if (!$this->links(new Attribute($name))) {
                continue;
            }

            throw new RuntimeException(sprintf(
                'The object class "%s" requires "%s", which is stored as links and can be emptied by a removal.',
                $objectClass->primaryName(),
                $name,
            ));
        }
    }

    /**
     * Refuses a back-link no store could maintain.
     *
     * @throws RuntimeException when a back-link declaration cannot be honoured
     */
    public function assertBacklinksAreDerivable(): void
    {
        foreach ($this->schema->getAttributeTypes() as $type) {
            $this->assertBacklinkIsDerivable($type);
        }
    }

    /**
     * @throws RuntimeException when the type declares a back-link that cannot be honoured
     */
    public function assertBacklinkIsDerivable(AttributeType $type): void
    {
        $forward = $type->linkedBy();

        if ($forward === null) {
            return;
        }
        $name = $type->primaryName();

        if (!$this->links(new Attribute($forward))) {
            throw new RuntimeException(sprintf(
                'The attribute "%s" reverses "%s", which is not stored as links.',
                $name,
                $forward,
            ));
        }

        if ($this->links(new Attribute($name))) {
            throw new RuntimeException(sprintf(
                'The attribute "%s" is stored as links and cannot also reverse one.',
                $name,
            ));
        }

        if ($this->carriesUid($forward)) {
            throw new RuntimeException(sprintf(
                'The attribute "%s" cannot reverse "%s" because its values carry a uid.',
                $name,
                $forward,
            ));
        }

        if (!$type->noUserModification) {
            throw new RuntimeException(sprintf(
                'The attribute "%s" reverses "%s" and must be declared NO-USER-MODIFICATION.',
                $name,
                $forward,
            ));
        }
    }

    /**
     * A directory declaring none pays for nothing, so every caller can short circuit on this.
     */
    public function isEmpty(): bool
    {
        return $this->resolved() === [];
    }

    /**
     * The entry's linked values, keyed by normalized description.
     *
     * @return array<string, list<string>>
     */
    public function valuesOf(Entry $entry): array
    {
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            if (!$this->links($attribute)) {
                continue;
            }

            $values[LinkDescription::of($attribute)] = array_values($attribute->getValues());
        }

        return $values;
    }

    /**
     * The entry's values under every description of the linked type that carries each option the one named does.
     *
     * @return list<string>
     */
    public function valuesUnder(
        Entry $entry,
        string $description,
    ): array {
        $wanted = new Attribute($description);
        $type = $this->primaryType($wanted->getName());
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            if ($this->primaryType($attribute->getName()) !== $type || !self::carriesEachOption($attribute, $wanted)) {
                continue;
            }

            foreach ($attribute->getValues() as $value) {
                $values[] = $value;
            }
        }

        return $values;
    }

    /**
     * The entry with its linked attributes under their schema names, copied only when one is spelled otherwise.
     */
    public function withSchemaNames(Entry $entry): Entry
    {
        foreach ($entry->getAttributes() as $attribute) {
            if ($this->isSpelledOtherwise($attribute)) {
                return $this->respelled($entry);
            }
        }

        return $entry;
    }

    private function primaryType(string $name): string
    {
        return Attribute::normalizeName($this->primaryName(Attribute::normalizeName($name)));
    }

    private static function isRanged(Attribute $attribute): bool
    {
        if (!$attribute->hasOptions()) {
            return false;
        }

        foreach ($attribute->getOptions() as $option) {
            if ($option->isRange()) {
                return true;
            }
        }

        return false;
    }

    private static function carriesEachOption(
        Attribute $attribute,
        Attribute $wanted,
    ): bool {
        foreach ($wanted->getOptions() as $option) {
            if (!$attribute->getOptions()->has($option)) {
                return false;
            }
        }

        return true;
    }

    private function isSpelledOtherwise(Attribute $attribute): bool
    {
        return $this->links($attribute)
            && $attribute->getName() !== $this->primaryName($attribute->getName());
    }

    private function respelled(Entry $entry): Entry
    {
        $respelled = $entry->makeCopy();

        foreach ($this->valuesOf($entry) as $name => $values) {
            $respelled->set(
                $this->primaryName($name),
                ...$values,
            );
        }

        return $respelled;
    }

    /**
     * A type counts when the holder's structural class allows it or it is operational, which keeps an auxiliary class
     * such as extensibleObject from making an entry a group.
     *
     * @return array<string, true>
     */
    private function resolveBacklinkedTypes(Entry $holder): array
    {
        $allowed = $this->allowedByStructuralClass($holder);
        $types = [];

        foreach ($this->schema->getAttributeTypes() as $type) {
            $isCounted = $type->isLinked() && self::isCountedUnder(
                $type,
                $allowed,
            );

            if (!$isCounted) {
                continue;
            }

            foreach ($type->names !== [] ? $type->names : [$type->oid] as $name) {
                $types[Attribute::normalizeName($name)] = true;
            }
        }

        return $types;
    }

    /**
     * @param array<string, true> $allowed
     */
    private static function isCountedUnder(
        AttributeType $type,
        array $allowed,
    ): bool {
        return $type->usage !== AttributeUsage::UserApplications
            || isset($allowed[strtolower($type->names[0] ?? $type->oid)]);
    }

    /**
     * @return array<string, true>
     */
    private function allowedByStructuralClass(Entry $holder): array
    {
        $head = ObjectClassChain::forEntry(
            $this->schema,
            $holder,
        )->structuralHead;

        return $head === null
            ? []
            : $this->allowedByChainOf($head);
    }

    /**
     * @return array<string, true>
     */
    private function allowedByChainOf(ObjectClass $head): array
    {
        $chain = new ObjectClassChain(
            $this->schema,
            [$head],
        );

        return array_fill_keys(
            [...$chain->must, ...$chain->may],
            true,
        );
    }

    private function resolveBacklinks(): Backlinks
    {
        $reverses = [];
        $read = [];

        foreach ($this->schema->getAttributeTypes() as $type) {
            $forward = $type->linkedBy();
            if ($forward === null) {
                continue;
            }

            $linked = Attribute::normalizeName($forward);
            $names = $type->names !== []
                ? $type->names
                : [$type->oid];

            foreach ($names as $name) {
                $reverses[Attribute::normalizeName($name)] = $linked;
            }

            // Values come back under one name per type, since repeating them under every alias would only duplicate.
            $read[$type->primaryName()] = $linked;
        }

        return new Backlinks(
            $reverses,
            $read,
        );
    }

    /**
     * @return array<string, bool>
     */
    private function resolved(): array
    {
        if ($this->names !== null) {
            return $this->names;
        }
        $names = [];

        foreach ($this->schema->getAttributeTypes() as $type) {
            if (!$type->isLinked()) {
                continue;
            }
            // Resolved through the supertype, since a type declaring no syntax inherits it.
            $carriesUid = $this->schema->getSyntaxOid($type->oid) === SyntaxOid::OID_NAME_AND_OPTIONAL_UID;

            $typeNames = $type->names !== []
                ? $type->names
                : [$type->oid];

            foreach ($typeNames as $name) {
                $names[Attribute::normalizeName($name)] = $carriesUid;
            }
        }

        return $this->names = $names;
    }
}
