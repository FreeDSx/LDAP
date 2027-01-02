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

namespace FreeDSx\Ldap\Schema\Definition;

/**
 * An attribute type definition per RFC 4512 §4.1.2.
 */
final readonly class AttributeType implements NamedDefinitionInterface
{
    use DefinitionStringTrait;

    /**
     * Marks values readable only by a subject holding a confidential-access grant; RFC 4512 §4.1 vendor extension.
     */
    public const EXTENSION_CONFIDENTIAL = 'X-CONFIDENTIAL';

    /**
     * Marks confidential values that an allow only reaches by name and no audit sink receives.
     */
    public const EXTENSION_SECRET = 'X-SECRET';

    /**
     * Marks values as references to entries, stored as links to their IDs.
     */
    public const EXTENSION_LINKED = 'X-LINKED';

    /**
     * Names the linked attribute this one is the reverse of, whose values are the entries linking here.
     */
    public const EXTENSION_LINKED_BY = 'X-LINKED-BY';

    /**
     * Caps how many values an entry may hold for this type.
     */
    public const EXTENSION_MAX_VALUES = 'X-MAX-VALUES';

    /**
     * Caps how many bytes each value of this type may take.
     */
    public const EXTENSION_MAX_VALUE_BYTES = 'X-MAX-VALUE-BYTES';

    /**
     * The value an extension carries when it is set; extension values are qdstrings, not booleans.
     */
    public const EXTENSION_ENABLED_VALUE = 'TRUE';

    /**
     * The value X-MAX-VALUES or X-MAX-VALUE-BYTES carries to lift its cap for a type entirely.
     */
    public const EXTENSION_UNLIMITED_VALUES = 0;

    /**
     * @param list<string> $names
     * @param array<string, list<string>> $extensions
     */
    public function __construct(
        public string $oid,
        public array $names,
        public ?string $equalityOid = null,
        public ?string $orderingOid = null,
        public ?string $substringOid = null,
        public ?string $syntaxOid = null,
        public bool $singleValue = false,
        public bool $collective = false,
        public bool $noUserModification = false,
        public AttributeUsage $usage = AttributeUsage::UserApplications,
        public ?string $superTypeOid = null,
        public ?string $desc = null,
        public bool $obsolete = false,
        public array $extensions = [],
    ) {}

    public function primaryName(): string
    {
        return $this->names[0] ?? $this->oid;
    }

    /**
     * Whether values are withheld from anyone without a confidential-access grant, in results and in filters.
     */
    public function isConfidential(): bool
    {
        return $this->isSecret() || $this->isEnabled(self::EXTENSION_CONFIDENTIAL);
    }

    /**
     * Whether values are passwords, private keys or the like.
     */
    public function isSecret(): bool
    {
        return $this->isEnabled(self::EXTENSION_SECRET);
    }

    /**
     * Whether values name entries, which the backend stores as links and resolves to their current DNs.
     */
    public function isLinked(): bool
    {
        return $this->isEnabled(self::EXTENSION_LINKED);
    }

    /**
     * The linked attribute this one reverses, whose values name entries linking here, or null when it reverses none.
     */
    public function linkedBy(): ?string
    {
        return $this->extensions[self::EXTENSION_LINKED_BY][0] ?? null;
    }

    /**
     * How many values an entry may hold. Zero for no cap, or null to leave the server default in force.
     */
    public function maxValues(): ?int
    {
        return $this->declaredLimit(self::EXTENSION_MAX_VALUES);
    }

    /**
     * How many bytes each value may take, zero for no cap or null to leave the server default in force.
     */
    public function maxValueBytes(): ?int
    {
        return $this->declaredLimit(self::EXTENSION_MAX_VALUE_BYTES);
    }

    /**
     * Returns a copy carrying the given extensions in place of the current ones.
     *
     * @param array<string, list<string>> $extensions
     *
     * @api
     */
    public function withExtensions(array $extensions): self
    {
        return new self(
            oid: $this->oid,
            names: $this->names,
            equalityOid: $this->equalityOid,
            orderingOid: $this->orderingOid,
            substringOid: $this->substringOid,
            syntaxOid: $this->syntaxOid,
            singleValue: $this->singleValue,
            collective: $this->collective,
            noUserModification: $this->noUserModification,
            usage: $this->usage,
            superTypeOid: $this->superTypeOid,
            desc: $this->desc,
            obsolete: $this->obsolete,
            extensions: $extensions,
        );
    }

    /**
     * Produces the description string used in the subschema attributeTypes attribute.
     */
    public function toDescriptionString(): string
    {
        $parts = array_filter([
            '( ' . $this->oid,
            $this->token(
                DefinitionKeyword::NAME,
                $this->names !== []
                    ? $this->formatDescriptors($this->names)
                    : null,
            ),
            $this->token(
                DefinitionKeyword::DESC,
                $this->desc !== null
                    ? $this->quoteString($this->desc)
                    : null,
            ),
            $this->flag(
                DefinitionKeyword::OBSOLETE,
                $this->obsolete,
            ),
            $this->token(
                DefinitionKeyword::SUP,
                $this->superTypeOid,
            ),
            $this->token(
                DefinitionKeyword::EQUALITY,
                $this->equalityOid,
            ),
            $this->token(
                DefinitionKeyword::ORDERING,
                $this->orderingOid,
            ),
            $this->token(
                DefinitionKeyword::SUBSTR,
                $this->substringOid,
            ),
            $this->token(
                DefinitionKeyword::SYNTAX,
                $this->syntaxOid,
            ),
            $this->flag(
                DefinitionKeyword::SINGLE_VALUE,
                $this->singleValue,
            ),
            $this->flag(
                DefinitionKeyword::COLLECTIVE,
                $this->collective,
            ),
            $this->flag(
                DefinitionKeyword::NO_USER_MODIFICATION,
                $this->noUserModification,
            ),
            $this->token(
                DefinitionKeyword::USAGE,
                $this->usage !== AttributeUsage::UserApplications
                    ? $this->usage->value
                    : null,
            ),
        ]);

        foreach ($this->extensions as $name => $values) {
            $parts[] = $name . ' ' . $this->formatDescriptors($values);
        }

        return implode(' ', $parts) . ' )';
    }

    private function isEnabled(string $extension): bool
    {
        return in_array(
            self::EXTENSION_ENABLED_VALUE,
            array_map(
                strtoupper(...),
                $this->extensions[$extension] ?? [],
            ),
            true,
        );
    }

    /**
     * A limit an extension declares, where anything but digits reads as undeclared since extensions carry no syntax.
     */
    private function declaredLimit(string $extension): ?int
    {
        $declared = $this->extensions[$extension][0] ?? null;

        return $declared !== null && ctype_digit($declared)
            ? (int) $declared
            : null;
    }
}
