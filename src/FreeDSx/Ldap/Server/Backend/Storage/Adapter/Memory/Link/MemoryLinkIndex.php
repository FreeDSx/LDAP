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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory\Link;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Link\AskedLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

use function array_keys;
use function array_values;

/**
 * The entries naming each target through a linked attribute some back-link reverses, kept as an in-memory store writes.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class MemoryLinkIndex
{
    /**
     * @var array<string, array<string, array<string, true>>> owner DNs keyed by primary forward attribute and target
     */
    private array $linksByTarget = [];

    /**
     * @var array<string, true>|null lowercased primary forward attribute names reversed by at least one back-link
     */
    private ?array $reversedPrimaries = null;

    public function __construct(
        private readonly LinkedAttributes $linkedAttributes,
    ) {}

    /**
     * Updates the reverse link index for a stored entry, using the delta when only specific links changed.
     */
    public function recordWrite(
        string $ownerLcDn,
        Entry $stored,
        LinkDelta $links,
        ?Entry $previous,
    ): void {
        if ($this->reversedPrimaries() === []) {
            return;
        }
        if ($previous === null) {
            $this->indexOwner(
                $ownerLcDn,
                $stored,
            );

            return;
        }

        $this->rewriteOwner(
            $ownerLcDn,
            $stored,
            $links,
            $previous,
        );
    }

    /**
     * Removes every reverse link originating from an owner entry.
     */
    public function forgetOwner(
        string $ownerLcDn,
        Entry $entry,
    ): void {
        foreach (array_keys($this->reversedPrimaries()) as $primary) {
            $this->unlinkAll(
                $primary,
                $this->valuesOn(
                    $entry,
                    $primary,
                ),
                $ownerLcDn,
            );
        }
    }

    /**
     * Moves the reverse links an owner holds from its old DN to the one it was renamed to.
     */
    public function moveOwner(
        string $fromLcDn,
        string $toLcDn,
        Entry $entry,
    ): void {
        $this->forgetOwner(
            $fromLcDn,
            $entry,
        );
        $this->indexOwner(
            $toLcDn,
            $entry,
        );
    }

    /**
     * Indexes all back-link-reversed forward links carried by an owner entry.
     */
    public function indexOwner(
        string $ownerLcDn,
        Entry $entry,
    ): void {
        foreach (array_keys($this->reversedPrimaries()) as $primary) {
            $this->linkAll(
                $primary,
                $this->valuesOn(
                    $entry,
                    $primary,
                ),
                $ownerLcDn,
            );
        }
    }

    /**
     * Which of the asked values the entry holds, matched by the entry each names and the uid it carries.
     *
     * @param array<string, Entry> $entries
     * @return list<string>
     */
    public function heldLinkValues(
        Dn $owner,
        string $attribute,
        AskedLinks $asked,
        array $entries,
    ): array {
        $found = [];
        $heldValues = $this->linkValues(
            $owner,
            $attribute,
            $entries,
        );

        foreach ($heldValues as $held) {
            $target = $this->linkedAttributes->targetOf(
                $attribute,
                $held,
            );
            $value = $asked->valueOf(
                $target->lcDn,
                $target->uid,
            );

            if ($value !== null) {
                $found[] = $value;
            }
        }

        return $found;
    }

    /**
     * Any single value held by the entry for the linked or back-link attribute.
     *
     * @param array<string, Entry> $entries
     */
    public function anyLinkValue(
        Dn $owner,
        string $attribute,
        array $entries,
    ): ?string {
        $reversed = $this->linkedAttributes->linkedBy($attribute);

        if ($reversed !== null) {
            return $this->firstOwnerOf(
                $reversed,
                $owner->normalizedString(),
                $entries,
            );
        }

        return ($entries[$owner->normalizedString()] ?? null)
            ?->get(
                $this->linkedAttributes->primaryName($attribute),
                true,
            )
            ?->firstValue();
    }

    /**
     * Every value held by the entry for the linked or back-link attribute.
     *
     * @param array<string, Entry> $entries
     * @return list<string>
     */
    public function linkValues(
        Dn $owner,
        string $attribute,
        array $entries,
    ): array {
        $reversed = $this->linkedAttributes->linkedBy($attribute);

        if ($reversed !== null) {
            return $this->ownersOf(
                $reversed,
                $owner->normalizedString(),
                $entries,
            );
        }

        return array_values(
            ($entries[$owner->normalizedString()] ?? null)
                ?->get(
                    $this->linkedAttributes->primaryName($attribute),
                    true,
                )
                ?->getValues() ?? [],
        );
    }

    /**
     * The stored DN of every entry naming the target through the linked attribute.
     *
     * @param array<string, Entry> $entries
     * @return list<string>
     */
    public function ownersOf(
        string $linked,
        string $targetLcDn,
        array $entries,
    ): array {
        $primary = $this->primaryKey($linked);
        $ownerDns = [];

        foreach (array_keys($this->linksByTarget[$primary][$targetLcDn] ?? []) as $ownerLcDn) {
            $owner = $entries[(string) $ownerLcDn] ?? null;
            if ($owner !== null) {
                $ownerDns[] = $owner->getDn()->toString();
            }
        }

        return $ownerDns;
    }

    /**
     * @param array<string, Entry> $entries
     */
    private function firstOwnerOf(
        string $linked,
        string $targetLcDn,
        array $entries,
    ): ?string {
        $primary = $this->primaryKey($linked);

        foreach (array_keys($this->linksByTarget[$primary][$targetLcDn] ?? []) as $ownerLcDn) {
            $owner = $entries[(string) $ownerLcDn] ?? null;
            if ($owner !== null) {
                return $owner->getDn()->toString();
            }
        }

        return null;
    }

    private function rewriteOwner(
        string $ownerLcDn,
        Entry $stored,
        LinkDelta $links,
        Entry $previous,
    ): void {
        if ($links->isUntouched()) {
            return;
        }
        if (!$links->isEmpty()) {
            $this->applyDeltaToIndex(
                $ownerLcDn,
                $links,
            );

            return;
        }

        $this->forgetOwner(
            $ownerLcDn,
            $previous,
        );
        $this->indexOwner(
            $ownerLcDn,
            $stored,
        );
    }

    private function applyDeltaToIndex(
        string $ownerLcDn,
        LinkDelta $links,
    ): void {
        $reversed = $this->reversedPrimaries();

        foreach ($links->names() as $name) {
            $primary = $this->primaryKey($name);
            if (!isset($reversed[$primary])) {
                continue;
            }
            $this->unlinkAll(
                $primary,
                $links->removed($name),
                $ownerLcDn,
            );
            $this->linkAll(
                $primary,
                $links->added($name),
                $ownerLcDn,
            );
        }
    }

    /**
     * @param list<string> $values
     */
    private function linkAll(
        string $primary,
        array $values,
        string $ownerLcDn,
    ): void {
        foreach ($values as $value) {
            $this->link(
                $primary,
                $this->targetLcDn(
                    $primary,
                    $value,
                ),
                $ownerLcDn,
            );
        }
    }

    /**
     * @param list<string> $values
     */
    private function unlinkAll(
        string $primary,
        array $values,
        string $ownerLcDn,
    ): void {
        foreach ($values as $value) {
            $this->unlink(
                $primary,
                $this->targetLcDn(
                    $primary,
                    $value,
                ),
                $ownerLcDn,
            );
        }
    }

    private function link(
        string $linked,
        string $targetLcDn,
        string $ownerLcDn,
    ): void {
        $this->linksByTarget[$linked][$targetLcDn][$ownerLcDn] = true;
    }

    private function unlink(
        string $linked,
        string $targetLcDn,
        string $ownerLcDn,
    ): void {
        if (!isset($this->linksByTarget[$linked][$targetLcDn][$ownerLcDn])) {
            return;
        }
        unset($this->linksByTarget[$linked][$targetLcDn][$ownerLcDn]);

        if ($this->linksByTarget[$linked][$targetLcDn] === []) {
            unset($this->linksByTarget[$linked][$targetLcDn]);
        }
        if ($this->linksByTarget[$linked] === []) {
            unset($this->linksByTarget[$linked]);
        }
    }

    private function targetLcDn(
        string $linked,
        string $value,
    ): string {
        return $this->linkedAttributes->targetOf(
            $linked,
            $value,
        )->lcDn;
    }

    /**
     * @return list<string>
     */
    private function valuesOn(
        Entry $entry,
        string $attribute,
    ): array {
        return array_values(
            $entry->get(
                $attribute,
                true,
            )?->getValues() ?? [],
        );
    }

    /**
     * @return array<string, true>
     */
    private function reversedPrimaries(): array
    {
        if ($this->reversedPrimaries !== null) {
            return $this->reversedPrimaries;
        }
        $primaries = [];

        foreach ($this->linkedAttributes->backlinks()->linkedNames() as $linked) {
            $primaries[$this->primaryKey($linked)] = true;
        }

        return $this->reversedPrimaries = $primaries;
    }

    private function primaryKey(string $attribute): string
    {
        return Attribute::normalizeName($this->linkedAttributes->primaryName($attribute));
    }
}
