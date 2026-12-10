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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Memory;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Search\Filter\AndFilter;
use FreeDSx\Ldap\Search\Filter\EqualityFilter;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\AttributeIndexForms;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;

use function array_intersect_key;
use function array_keys;
use function usort;

/**
 * Narrows in-memory list candidates to key-ordered DNs when an equality filter can be satisfied by an index.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryCandidateNarrower
{
    public function __construct(
        private Schema $schema,
        private LinkedAttributes $linkedAttributes,
        private AttributeIndexForms $indexForms,
    ) {}

    /**
     * Candidate normalised DNs in ascending entry-key order, or null when the filter requires a full scan.
     *
     * @return list<string>|null
     */
    public function narrow(
        FilterInterface $filter,
        MemoryDataset $dataset,
    ): ?array {
        $matched = $this->matchedSet(
            $filter,
            $dataset,
        );

        if ($matched === null) {
            return null;
        }
        if ($matched === []) {
            return [];
        }

        return $this->sortByKey(
            $matched,
            $dataset->keys,
        );
    }

    /**
     * @return array<string, true>|null
     */
    private function matchedSet(
        FilterInterface $filter,
        MemoryDataset $dataset,
    ): ?array {
        if ($filter instanceof EqualityFilter) {
            return $this->narrowEquality(
                $filter,
                $dataset,
            );
        }
        if ($filter instanceof AndFilter) {
            return $this->narrowAnd(
                $filter,
                $dataset,
            );
        }

        return null;
    }

    /**
     * @return array<string, true>|null
     */
    private function narrowAnd(
        AndFilter $filter,
        MemoryDataset $dataset,
    ): ?array {
        $intersection = null;

        foreach ($filter as $child) {
            $childMatched = $this->matchedSet(
                $child,
                $dataset,
            );
            if ($childMatched === null) {
                continue;
            }
            if ($childMatched === []) {
                return [];
            }
            $intersection = $intersection === null
                ? $childMatched
                : array_intersect_key(
                    $intersection,
                    $childMatched,
                );
            if ($intersection === []) {
                return [];
            }
        }

        return $intersection;
    }

    /**
     * @return array<string, true>|null
     */
    private function narrowEquality(
        EqualityFilter $filter,
        MemoryDataset $dataset,
    ): ?array {
        $attribute = new Attribute($filter->getAttribute());
        if ($attribute->hasOptions()) {
            return null;
        }
        $name = $attribute->getName();
        if ($this->schema->hasSubtypes($name)) {
            return null;
        }
        $linked = $this->linkedAttributes->linkedBy($name);
        if ($linked !== null) {
            return $this->narrowBacklink(
                $name,
                $linked,
                $filter->getValue(),
                $dataset,
            );
        }

        return $dataset->equality->candidates(
            $name,
            $filter->getValue(),
        );
    }

    /**
     * @return array<string, true>|null
     */
    private function narrowBacklink(
        string $backlink,
        string $linked,
        string $ownerDn,
        MemoryDataset $dataset,
    ): ?array {
        $matchesByLink = $this->indexForms->matchesByLink(
            $backlink,
            false,
        );
        if (!$matchesByLink) {
            return null;
        }

        return $this->backlinkMembers(
            $linked,
            $ownerDn,
            $dataset,
        );
    }

    /**
     * @return array<string, true>
     */
    private function backlinkMembers(
        string $linked,
        string $ownerDn,
        MemoryDataset $dataset,
    ): array {
        $owner = $dataset->entries[Dn::normalized($ownerDn)] ?? null;
        if ($owner === null) {
            return [];
        }
        $primary = $this->linkedAttributes->primaryName($linked);
        $values = $owner->get(
            $primary,
            true,
        )?->getValues() ?? [];
        $matched = [];

        foreach ($values as $value) {
            $targetLcDn = $this->linkedAttributes->targetOf(
                $linked,
                $value,
            )->lcDn;
            if (isset($dataset->entries[$targetLcDn])) {
                $matched[$targetLcDn] = true;
            }
        }

        return $matched;
    }

    /**
     * @param array<string, true> $matched
     * @param array<string, int> $keys
     * @return list<string>
     */
    private function sortByKey(
        array $matched,
        array $keys,
    ): array {
        $dns = array_keys($matched);

        usort(
            $dns,
            static fn(string $a, string $b): int => ($keys[$a] ?? 0) <=> ($keys[$b] ?? 0),
        );

        return $dns;
    }
}
