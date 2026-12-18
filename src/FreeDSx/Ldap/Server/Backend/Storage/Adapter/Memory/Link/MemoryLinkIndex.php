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
use Generator;

use function array_keys;
use function array_values;
use function strtolower;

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
     * @var array<string, array<string, array<string, array<string, true>>>> the descriptions each owner DN names a
     *     target under, keyed by primary forward attribute and target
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
     * The same links read under another configuration's linked attributes, which must key them the same way.
     */
    public function readBy(LinkedAttributes $linkedAttributes): self
    {
        if ($linkedAttributes === $this->linkedAttributes) {
            return $this;
        }
        $index = new self($linkedAttributes);
        $index->linksByTarget = $this->linksByTarget;

        return $index;
    }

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
        foreach ($this->reversedValuesOf($entry) as $description => $values) {
            $this->unlinkAll(
                $description,
                $values,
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
        foreach ($this->reversedValuesOf($entry) as $description => $values) {
            $this->linkAll(
                $description,
                $values,
                $ownerLcDn,
            );
        }
    }

    /**
     * Which of the asked values the entry holds under any description carrying the options of the one named.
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
        return $this->askedAmong(
            $this->linkValues(
                $owner,
                $attribute,
                $entries,
            ),
            $attribute,
            $asked,
        );
    }

    /**
     * Which of the asked values the entry holds under exactly the description, as a write tells descriptions apart.
     *
     * @param array<string, Entry> $entries
     * @return list<string>
     */
    public function heldLinkValuesUnder(
        Dn $owner,
        string $description,
        AskedLinks $asked,
        array $entries,
    ): array {
        $entry = $entries[$owner->normalizedString()] ?? null;

        return $this->askedAmong(
            array_values($entry?->get(
                $this->linkedAttributes->primaryName($description),
                true,
            )?->getValues() ?? []),
            $description,
            $asked,
        );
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

        return $this->linkValues(
            $owner,
            $attribute,
            $entries,
        )[0] ?? null;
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

        $entry = $entries[$owner->normalizedString()] ?? null;

        return $entry === null
            ? []
            : $this->linkedAttributes->valuesUnder(
                $entry,
                $attribute,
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
        $ownerDns = [];
        $owners = $this->countedOwnersOf(
            $linked,
            $targetLcDn,
            $entries,
        );

        foreach ($owners as $owner) {
            $ownerDns[] = $owner->getDn()->toString();
        }

        return $ownerDns;
    }

    /**
     * The asked values among those held, matched by the entry each names and the uid it carries.
     *
     * @param list<string> $heldValues
     * @return list<string>
     */
    private function askedAmong(
        array $heldValues,
        string $attribute,
        AskedLinks $asked,
    ): array {
        $found = [];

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
     * @param array<string, Entry> $entries
     */
    private function firstOwnerOf(
        string $linked,
        string $targetLcDn,
        array $entries,
    ): ?string {
        $owners = $this->countedOwnersOf(
            $linked,
            $targetLcDn,
            $entries,
        );

        foreach ($owners as $owner) {
            return $owner->getDn()->toString();
        }

        return null;
    }

    /**
     * Each stored entry naming the target that the target's back-link counts, decided by what the entry is now.
     *
     * @param array<string, Entry> $entries
     * @return Generator<int, Entry>
     */
    private function countedOwnersOf(
        string $linked,
        string $targetLcDn,
        array $entries,
    ): Generator {
        $primary = $this->primaryKey($linked);

        foreach (array_keys($this->linksByTarget[$primary][$targetLcDn] ?? []) as $ownerLcDn) {
            $owner = $entries[(string) $ownerLcDn] ?? null;

            if ($owner !== null && $this->linkedAttributes->isBacklinkedBy($owner, $primary)) {
                yield $owner;
            }
        }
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
            if (!isset($reversed[$this->primaryKey($name)])) {
                continue;
            }
            $this->unlinkAll(
                $name,
                $links->removed($name),
                $ownerLcDn,
            );
            $this->linkAll(
                $name,
                $links->added($name),
                $ownerLcDn,
            );
        }
    }

    /**
     * @param list<string> $values
     */
    private function linkAll(
        string $description,
        array $values,
        string $ownerLcDn,
    ): void {
        $primary = $this->primaryKey($description);
        $described = $this->descriptionKey($description);

        foreach ($values as $value) {
            $targetLcDn = $this->targetLcDn(
                $primary,
                $value,
            );
            $this->linksByTarget[$primary][$targetLcDn][$ownerLcDn][$described] = true;
        }
    }

    /**
     * @param list<string> $values
     */
    private function unlinkAll(
        string $description,
        array $values,
        string $ownerLcDn,
    ): void {
        $primary = $this->primaryKey($description);
        $described = $this->descriptionKey($description);

        foreach ($values as $value) {
            $this->unlink(
                $primary,
                $this->targetLcDn(
                    $primary,
                    $value,
                ),
                $ownerLcDn,
                $described,
            );
        }
    }

    /**
     * The owner stops naming the target only once no description of the attribute still names it.
     */
    private function unlink(
        string $linked,
        string $targetLcDn,
        string $ownerLcDn,
        string $description,
    ): void {
        if (!isset($this->linksByTarget[$linked][$targetLcDn][$ownerLcDn][$description])) {
            return;
        }
        unset($this->linksByTarget[$linked][$targetLcDn][$ownerLcDn][$description]);

        if ($this->linksByTarget[$linked][$targetLcDn][$ownerLcDn] === []) {
            unset($this->linksByTarget[$linked][$targetLcDn][$ownerLcDn]);
        }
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
     * The entry's values of the linked attributes some back-link reverses, keyed by description.
     *
     * @return array<string, list<string>>
     */
    private function reversedValuesOf(Entry $entry): array
    {
        $reversed = $this->reversedPrimaries();

        if ($reversed === []) {
            return [];
        }
        $values = [];

        foreach ($this->linkedAttributes->valuesOf($entry) as $description => $held) {
            if (isset($reversed[$this->primaryKey($description)])) {
                $values[$description] = $held;
            }
        }

        return $values;
    }

    private function descriptionKey(string $description): string
    {
        return strtolower($this->linkedAttributes->primaryName($description));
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
