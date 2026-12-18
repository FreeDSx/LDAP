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

use function array_unique;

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
     * @var array<string, string> the equality rule OID each indexed attribute is keyed by, empty when it names none
     */
    private array $rules;

    /**
     * @param list<string> $attributes
     */
    public function __construct(
        Schema $schema,
        private AttributeIndexForms $indexForms,
        array $attributes,
    ) {
        $spellings = [];
        $rules = [];

        foreach ($attributes as $attribute) {
            // A derived value is never stored, and a rule that is not keyed could never answer from it.
            if (self::describesAnyDerivedAttribute($attribute) || !$this->indexForms->hasEqualityKey($attribute)) {
                continue;
            }
            $spelled = self::spellingsOf(
                $schema,
                $attribute,
            );
            $spellings += $spelled;

            foreach (array_unique($spelled) as $primary) {
                $rules[$primary] = $schema->getEqualityRuleOid($primary) ?? '';
            }
        }
        $this->spellings = $spellings;
        $this->rules = $rules;
    }

    /**
     * Each spelling of an indexed attribute, mapped to its lowercased primary name.
     *
     * @return array<string, string>
     */
    public function spellings(): array
    {
        return $this->spellings;
    }

    /**
     * The equality rule OID each indexed attribute's values are keyed by, empty when its type names none.
     *
     * @return array<string, string>
     */
    public function rules(): array
    {
        return $this->rules;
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
