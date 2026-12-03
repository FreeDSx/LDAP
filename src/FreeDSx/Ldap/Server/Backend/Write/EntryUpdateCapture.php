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

namespace FreeDSx\Ldap\Server\Backend\Write;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;

/**
 * Keeps chosen attributes of an entry as an update found it under its lock and as the attempt that committed stored it.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class EntryUpdateCapture
{
    /**
     * @var list<string>
     */
    private readonly array $attributes;

    private ?Entry $found = null;

    private ?Entry $before = null;

    private ?Entry $after = null;

    public function __construct(string ...$attributes)
    {
        $this->attributes = array_values($attributes);
    }

    /**
     * Keeps the chosen attributes of the entry as an attempt found it, before anything changes it in place.
     */
    public function found(Entry $current): void
    {
        $this->found = $this->kept($current);
    }

    /**
     * Keeps the chosen attributes of the entry as an attempt stored it, beside what that attempt found.
     */
    public function stored(Entry $entry): void
    {
        $this->before = $this->found;
        $this->after = $this->kept($entry);
    }

    /**
     * Forgets an update whose committed attempt stored nothing.
     */
    public function clear(): void
    {
        $this->found = null;
        $this->before = null;
        $this->after = null;
    }

    public function isStored(): bool
    {
        return $this->after !== null;
    }

    /**
     * The chosen attributes as the committed attempt found them, or null when it stored nothing.
     */
    public function before(): ?Entry
    {
        return $this->before;
    }

    /**
     * The chosen attributes as the committed attempt stored them, or null when it stored nothing.
     */
    public function after(): ?Entry
    {
        return $this->after;
    }

    /**
     * Only the untagged attributes, copied, as an attribute option names a separate attribute.
     */
    private function kept(Entry $entry): Entry
    {
        $kept = [];

        foreach ($this->attributes as $name) {
            $attribute = $entry->get(
                $name,
                true,
            );

            if ($attribute !== null) {
                $kept[] = new Attribute(
                    $attribute->getName(),
                    ...$attribute->getValues(),
                );
            }
        }

        return new Entry(
            $entry->getDn(),
            ...$kept,
        );
    }
}
