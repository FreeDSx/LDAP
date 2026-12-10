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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Search\Filter\FilterAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\Backlinks;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use Generator;

use function array_slice;
use function array_values;
use function count;

/**
 * Adds the back-links and cuts down the linked values a read of an in-memory store asks for.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryLinkProjector
{
    public function __construct(private LinkedAttributes $linkedAttributes) {}

    /**
     * The back-links to derive: those the read returns, its filter names, or its sort keys order by.
     */
    public function backlinksWanted(StorageListOptions $options): Backlinks
    {
        $wanted = $options->projection->backlinks;

        foreach (FilterAttributes::referenced($options->filter) ?? [] as $attribute) {
            $wanted[] = $attribute;
        }
        foreach ($options->sortKeys as $sortKey) {
            $wanted[] = Attribute::normalizeName($sortKey->getAttribute());
        }

        return $this->linkedAttributes
            ->backlinks()
            ->only($wanted);
    }

    /**
     * Projects requested back-links onto a single entry, returning the original when none apply.
     *
     * @param array<string, Entry> $entries
     */
    public function projectOn(
        Entry $entry,
        EntryProjection $projection,
        MemoryLinkIndex $index,
        array $entries,
    ): Entry {
        $backlinks = $this->linkedAttributes
            ->backlinks()
            ->only($projection->backlinks);

        if ($backlinks->isEmpty()) {
            return $entry;
        }

        return $this->attachBacklinks(
            $entry,
            $backlinks,
            $index,
            $entries,
        );
    }

    /**
     * Projects requested back-links onto every entry in a stream.
     *
     * @param iterable<Entry> $stream
     * @param array<string, Entry> $entries
     * @return Generator<int, Entry>
     */
    public function projectAll(
        iterable $stream,
        Backlinks $backlinks,
        MemoryLinkIndex $index,
        array $entries,
    ): Generator {
        foreach ($stream as $entry) {
            yield $this->attachBacklinks(
                $entry,
                $backlinks,
                $index,
                $entries,
            );
        }
    }

    /**
     * The entry with each attribute a slice was asked of cut down to it and named for what that left.
     */
    public function sliced(
        Entry $entry,
        EntryProjection $projection,
    ): Entry {
        $cap = $projection->linkCap ?? EntryProjection::DEFAULT_LINK_CAP;
        $sliced = $entry->makeCopy();

        foreach ($projection->windows as $name => $window) {
            $held = $sliced->get(
                $name,
                true,
            );

            if ($held === null) {
                continue;
            }
            $values = array_values($held->getValues());
            $slice = array_slice(
                $values,
                $window->first,
                $window->size($cap),
            );
            $sliced->reset($name);

            if ($slice === []) {
                continue;
            }

            $sliced->set(
                $window->nameFor(
                    $this->linkedAttributes->primaryName($name),
                    count($slice),
                    count($values) > $window->first + count($slice),
                ),
                ...$slice,
            );
        }

        return $sliced;
    }

    /**
     * @param array<string, Entry> $entries
     */
    private function attachBacklinks(
        Entry $entry,
        Backlinks $backlinks,
        MemoryLinkIndex $index,
        array $entries,
    ): Entry {
        $held = $this->backlinksOf(
            $entry->getDn()->normalizedString(),
            $backlinks,
            $index,
            $entries,
        );

        if ($held === []) {
            return $entry;
        }
        $copy = $entry->makeCopy();

        foreach ($held as $backlink => $values) {
            $copy->set(
                $backlink,
                ...$values,
            );
        }

        return $copy;
    }

    /**
     * The owners naming the target under each back-link asked for.
     *
     * @param array<string, Entry> $entries
     * @return array<string, list<string>>
     */
    private function backlinksOf(
        string $targetLcDn,
        Backlinks $backlinks,
        MemoryLinkIndex $index,
        array $entries,
    ): array {
        $held = [];

        foreach ($backlinks->linkedNames() as $linked) {
            $owners = $index->ownersOf(
                $linked,
                $targetLcDn,
                $entries,
            );
            if ($owners === []) {
                continue;
            }
            foreach ($backlinks->reversing($linked) as $name) {
                $held[$name] = $owners;
            }
        }

        return $held;
    }
}
