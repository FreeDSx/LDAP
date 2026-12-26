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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Query;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextKeys;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\NamingContext\NamingContextScope;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\EntryStream;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\ReadBounds;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;

use function array_chunk;
use function array_map;

/**
 * Answers list, count, child-DN and by-DN reads over PDO storage, handing each list to its sorted or unsorted read.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryLister implements ListEntryInterface
{
    /**
     * DNs per read, well inside the placeholder limits of every supported driver.
     */
    private const DN_BATCH_SIZE = 500;

    public function __construct(
        private UnsortedReads $unsorted,
        private SortedReads $sorted,
        private ListCounts $counts,
        private EntryRows $rows,
        private PdoConnection $connection,
        private EntryLookupQueries $queries,
        private NamingContextKeys $keys,
    ) {}

    public function list(StorageListOptions $options): EntryStream
    {
        $namingContext = $this->namingContextOf($options);

        return $options->sortKeys === []
            ? $this->unsorted->stream(
                $options,
                $namingContext,
            )
            : $this->sorted->stream(
                $options,
                $namingContext,
            );
    }

    /**
     * Read over the parent index in chunks, so the placeholder count stays inside driver limits.
     */
    public function childDNs(array $parents): array
    {
        $children = [];

        foreach (array_chunk($parents, self::DN_BATCH_SIZE) as $chunk) {
            $query = $this->queries->childDNs($chunk);
            $statement = $this->connection->execute(
                $query->sql,
                $query->params,
            );

            while (($lcDn = $statement->fetchStringColumn()) !== null) {
                $children[] = $lcDn;
            }
        }

        return $children;
    }

    public function entriesAt(
        array $targets,
        EntryProjection $projection = new EntryProjection(),
    ): array {
        $found = [];

        foreach (array_chunk($targets, self::DN_BATCH_SIZE) as $chunk) {
            $fetched = $this->rows->read(
                $this->queries->entriesAt(array_map(
                    static fn(Dn $dn): string => $dn->normalizedString(),
                    $chunk,
                )),
                new ReadBounds(),
                $projection,
            );

            foreach ($fetched as $row) {
                $found[$row->entry->getDn()->normalizedString()] = $row->entry;
            }
        }

        return self::inOrderOf(
            $targets,
            $found,
        );
    }

    public function countListed(StorageListOptions $options): ?int
    {
        return $this->counts->listed(
            $options,
            $this->namingContextOf($options),
        );
    }

    public function countAhead(
        StorageListOptions $options,
        string $assertion,
    ): ?int {
        return $this->counts->ahead(
            $options,
            $assertion,
            $this->namingContextOf($options),
        );
    }

    /**
     * The naming context the search is scoped to, or null when it spans every context or is confined without one.
     */
    private function namingContextOf(StorageListOptions $options): ?NamingContextScope
    {
        // Only a subtree scope reads across a context; a one-level scope is already confined to the parent.
        if (!$options->scope->subtree) {
            return null;
        }

        return $this->keys->scopeOf($options->scope->baseDn);
    }

    /**
     * @param list<Dn> $targets
     * @param array<string, Entry> $found keyed by canonical DN
     *
     * @return list<Entry> those found, in the order of the DNs
     */
    private static function inOrderOf(
        array $targets,
        array $found,
    ): array {
        $entries = [];

        foreach ($targets as $dn) {
            $entry = $found[$dn->normalizedString()] ?? null;

            if ($entry !== null) {
                $entries[] = $entry;
            }
        }

        return $entries;
    }
}
