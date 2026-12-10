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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Equality;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Backend\Storage\Derived\DerivedAttributeTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;

/**
 * The attributes an in-memory store keys by equality and the key each of their values is held under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryEqualityKeys
{
    use DerivedAttributeTrait;

    /**
     * @var array<string, string> lowercased primary name of an indexed attribute, keyed by each lowercased name and OID
     */
    private array $spellings;

    /**
     * @param list<string> $attributes
     */
    public function __construct(
        Schema $schema,
        private AttributeIndexForms $indexForms,
        array $attributes,
    ) {
        $spellings = [];

        foreach ($attributes as $attribute) {
            // A derived value is never stored, and a rule that is not keyed could never answer from it.
            if (self::describesAnyDerivedAttribute($attribute) || !$this->indexForms->hasEqualityKey($attribute)) {
                continue;
            }
            $spellings += self::spellingsOf(
                $schema,
                $attribute,
            );
        }
        $this->spellings = $spellings;
    }

    /**
     * The indexed attribute a name refers to, as a lowercased primary name, or null when it is not indexed.
     */
    public function indexedName(string $attribute): ?string
    {
        return $this->spellings[Attribute::normalizeName($attribute)] ?? null;
    }

    /**
     * The key a value is held under, or null when its matching rule cannot key it.
     */
    public function keyOf(
        string $primary,
        string $value,
    ): ?string {
        return $this->indexForms->key(
            $primary,
            $value,
        );
    }

    /**
     * Every value the entry holds for an indexed attribute under any spelling or option, by lowercased primary name.
     *
     * @return array<string, list<string>>
     */
    public function valuesOf(Entry $entry): array
    {
        if ($this->spellings === []) {
            return [];
        }
        $values = [];

        foreach ($entry->getAttributes() as $attribute) {
            $primary = $this->indexedName($attribute->getName());
            if ($primary === null) {
                continue;
            }
            foreach ($attribute->getValues() as $value) {
                $values[$primary][] = $value;
            }
        }

        return $values;
    }

    /**
     * @return array<string, string>
     */
    private static function spellingsOf(
        Schema $schema,
        string $attribute,
    ): array {
        $type = $schema->getAttributeType($attribute);
        if ($type === null) {
            return [Attribute::normalizeName($attribute) => Attribute::normalizeName($attribute)];
        }
        $primary = Attribute::normalizeName($type->primaryName());
        $spellings = [Attribute::normalizeName($type->oid) => $primary];

        foreach ($type->names as $name) {
            $spellings[Attribute::normalizeName($name)] = $primary;
        }

        return $spellings;
    }
}
