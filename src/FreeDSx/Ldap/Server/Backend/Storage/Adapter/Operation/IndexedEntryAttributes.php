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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Operation;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use LogicException;

use function array_shift;
use function strtolower;

/**
 * Transient strict-description index over an entry's attributes for the duration of a Modify.
 *
 * Note: It never alters the attributes of the source entry or a change, which storage and a retried change reuse.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class IndexedEntryAttributes
{
    /**
     * @var array<int, Attribute>
     */
    private array $attributes = [];

    /**
     * @var array<string, int>
     */
    private array $byKey = [];

    /**
     * @var array<string, non-empty-list<int>>
     */
    private array $duplicates = [];

    /**
     * @var array<int, true>
     */
    private array $cloned = [];

    private int $nextSlot = 0;

    /**
     * @var array<string, string>|null
     */
    private ?array $rdnValues = null;

    private function __construct(private readonly Dn $dn) {}

    public static function fromEntry(Entry $entry): self
    {
        $indexed = new self($entry->getDn());

        foreach ($entry->getAttributes() as $attribute) {
            $indexed->register(
                $attribute,
                false,
            );
        }

        return $indexed;
    }

    public function get(Attribute $attribute): ?Attribute
    {
        $slot = $this->byKey[self::strictKey($attribute)] ?? null;

        return $slot === null
            ? null
            : $this->attributes[$slot];
    }

    public function appendNew(Attribute $attribute): void
    {
        $this->register(
            clone $attribute,
            true,
        );
    }

    /**
     * @param string[] $values
     */
    public function addValues(
        Attribute $attribute,
        array $values,
    ): void {
        $this->mutableSlot($this->heldSlot(self::strictKey($attribute)))
            ->add(...$values);
    }

    /**
     * @param string[] $values
     */
    public function removeValues(
        Attribute $attribute,
        array $values,
    ): void {
        $key = self::strictKey($attribute);
        $existing = $this->mutableSlot($this->heldSlot($key));
        $existing->removeValues($values);

        // RFC 4511 4.6: removing every value an attribute currently holds removes the attribute itself.
        if ($existing->getValues() === []) {
            $this->removeByKey($key);
        }
    }

    public function replace(Attribute $attribute): void
    {
        $key = self::strictKey($attribute);
        $slot = $this->byKey[$key] ?? null;

        if ($slot === null) {
            $this->register(
                clone $attribute,
                true,
            );

            return;
        }
        $this->attributes[$slot] = clone $attribute;
        $this->cloned[$slot] = true;
    }

    public function remove(Attribute $attribute): void
    {
        $this->removeByKey(self::strictKey($attribute));
    }

    public function hasRdnAttribute(string $name): bool
    {
        return isset($this->rdnValues()[strtolower($name)]);
    }

    public function rdnValueOf(string $name): ?string
    {
        return $this->rdnValues()[strtolower($name)] ?? null;
    }

    public function toEntry(): Entry
    {
        $attributes = [];

        foreach ($this->attributes as $slot => $attribute) {
            $attributes[] = isset($this->cloned[$slot])
                ? $attribute
                : clone $attribute;
        }

        return Entry::raw(
            $this->dn,
            $attributes,
        );
    }

    private function register(
        Attribute $attribute,
        bool $isOwned,
    ): void {
        $slot = $this->nextSlot++;
        $this->attributes[$slot] = $attribute;

        if ($isOwned) {
            $this->cloned[$slot] = true;
        }
        $key = self::strictKey($attribute);

        if (!isset($this->byKey[$key])) {
            $this->byKey[$key] = $slot;

            return;
        }
        $this->duplicates[$key][] = $slot;
    }

    private function heldSlot(string $key): int
    {
        return $this->byKey[$key] ?? throw new LogicException(
            'Values can only be changed on an attribute the entry holds.',
        );
    }

    private function mutableSlot(int $slot): Attribute
    {
        if (!isset($this->cloned[$slot])) {
            $this->attributes[$slot] = clone $this->attributes[$slot];
            $this->cloned[$slot] = true;
        }

        return $this->attributes[$slot];
    }

    private function removeByKey(string $key): void
    {
        $slot = $this->byKey[$key] ?? null;

        if ($slot === null) {
            return;
        }
        unset(
            $this->attributes[$slot],
            $this->cloned[$slot],
        );

        if (!isset($this->duplicates[$key])) {
            unset($this->byKey[$key]);

            return;
        }
        $remaining = $this->duplicates[$key];
        $this->byKey[$key] = array_shift($remaining);

        if ($remaining === []) {
            unset($this->duplicates[$key]);

            return;
        }
        $this->duplicates[$key] = $remaining;
    }

    /**
     * @return array<string, string>
     */
    private function rdnValues(): array
    {
        if ($this->rdnValues !== null) {
            return $this->rdnValues;
        }
        $values = [];

        foreach ($this->dn->getRdn()->getAll() as $component) {
            $values[strtolower($component->getName())] ??= Rdn::unescape($component->getValue());
        }

        return $this->rdnValues = $values;
    }

    private static function strictKey(Attribute $attribute): string
    {
        $name = strtolower($attribute->getName());

        if (!$attribute->hasOptions()) {
            return $name;
        }
        $options = $attribute->getOptions()->toString(sortedlc: true);

        return $options === ''
            ? $name
            : "$name;$options";
    }
}
