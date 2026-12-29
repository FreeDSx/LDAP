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
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoEntryReadDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\EntryRowCodec;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\PdoEntryUpdateTarget;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement\PdoColumnCastTrait;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\EntryUpdateTarget;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadUpdateTargetInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;

/**
 * Reads single entries, and the facts about one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class EntryReader implements ReadEntryInterface, ReadUpdateTargetInterface
{
    use PdoColumnCastTrait;

    public function __construct(
        private PdoConnection $connection,
        private PdoEntryReadDialectInterface $dialect,
        private EntryRowCodec $codec,
        private EntryLinks $links,
    ) {}

    /**
     * The stored entry with its linked values resolved as far as the projection allows, or null when there is none.
     *
     * @throws StorageIoException when the stored row cannot be decoded
     */
    public function find(
        Dn $dn,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry {
        return $this->fetched(
            $this->dialect->queryFetchEntry(),
            $dn->normalizedString(),
            $projection,
        );
    }

    /**
     * @throws StorageIoException when the stored row cannot be decoded
     */
    public function findByUuid(
        string $uuid,
        EntryProjection $projection = new EntryProjection(),
    ): ?Entry {
        return $this->fetched(
            $this->dialect->queryFetchEntryByUuid(),
            strtolower($uuid),
            $projection,
        );
    }

    public function findForUpdate(
        Dn $dn,
        EntryProjection $projection,
    ): ?EntryUpdateTarget {
        $wholeLinks = $this->readsWholeLinks($projection);
        $row = $this->connection->execute(
            $this->dialect->queryFetchEntryForUpdate($wholeLinks),
            [$dn->normalizedString()],
        )->fetch();

        if (!is_array($row)) {
            return null;
        }

        return $this->updateTargetOf(
            $row,
            $projection,
            $wholeLinks,
        );
    }

    public function exists(Dn $dn): bool
    {
        return $this->connection
            ->execute(
                $this->dialect->queryExists(),
                [$dn->normalizedString()],
            )
            ->fetch() !== false;
    }

    public function hasChildren(Dn $dn): bool
    {
        return $this->connection
            ->execute(
                $this->dialect->queryHasChildren(),
                [$dn->normalizedString()],
            )
            ->fetch() !== false;
    }

    /**
     * Entries whose parent is not stored, which is what makes them the roots of the directory.
     *
     * @return list<Dn>
     */
    public function rootDnList(): array
    {
        $stmt = $this->connection->execute($this->dialect->queryRootDnList());
        $roots = [];

        while (($row = $stmt->fetch()) !== false) {
            if (!is_array($row) || !isset($row['dn']) || !is_string($row['dn'])) {
                continue;
            }
            $roots[] = (new Dn($row['dn']))->normalize();
        }

        return $roots;
    }

    /**
     * The one entry the query selects by its single key, decoded under the projection.
     *
     * @throws StorageIoException when the stored row cannot be decoded
     */
    private function fetched(
        string $query,
        string $key,
        EntryProjection $projection,
    ): ?Entry {
        $row = $this->connection
            ->execute(
                $query,
                [$key],
            )
            ->fetch();

        if (!is_array($row)) {
            return null;
        }

        return $this->decoded(
            $row,
            $projection,
        );
    }

    /**
     * @param array<array-key, mixed> $row
     */
    private function decoded(
        array $row,
        EntryProjection $projection,
    ): Entry {
        return $this->codec->decode(
            $row,
            $projection->allowed(),
            $this->linksFor(
                $row,
                $projection,
            ),
        );
    }

    /**
     * @param array<array-key, mixed> $row
     */
    private function updateTargetOf(
        array $row,
        EntryProjection $projection,
        bool $wholeLinks,
    ): EntryUpdateTarget {
        $links = $this->linksFor(
            $row,
            $projection,
        );
        $entry = $this->codec->decode(
            $row,
            $projection->allowed(),
            $links,
        );

        // An index diff needs every stored attribute, not just the projection.
        if ($projection->allowed() !== null) {
            return new EntryUpdateTarget($entry);
        }

        return new PdoEntryUpdateTarget(
            $entry,
            $this->intColumn($row['entry_id'] ?? null),
            $this->intColumn($row['naming_context_id'] ?? null),
            $this->stringColumn($row['entry_uuid'] ?? null),
            $wholeLinks ? array_change_key_case($links) : null,
            $wholeLinks && $this->intColumn($row['has_pending_links'] ?? null) !== 0,
        );
    }

    private function readsWholeLinks(EntryProjection $projection): bool
    {
        return $projection->allowed() === null
            && $projection->linkCap === null
            && $projection->windows === []
            && $projection->backlinks === []
            && $this->links->hydrates($projection);
    }

    /**
     * One entry's links, keyed by attribute name, or none when nothing is declared or the row carries no key.
     *
     * @param array<array-key, mixed> $row
     * @return array<string, list<string>>
     */
    private function linksFor(
        array $row,
        EntryProjection $projection,
    ): array {
        if (!$this->links->hydrates($projection) || $this->holdsNoLinks($row, $projection)) {
            return [];
        }

        $entryId = $row['entry_id'] ?? null;

        return is_int($entryId) || is_string($entryId)
            ? $this->links->forEntry(
                (int) $entryId,
                $projection,
            )
            : [];
    }

    /**
     * @param array<array-key, mixed> $row
     */
    private function holdsNoLinks(
        array $row,
        EntryProjection $projection,
    ): bool {
        // The row does not tell whether another entry links to this one.
        return $projection->backlinks === []
            && isset($row['has_links'])
            && $this->intColumn($row['has_links']) === 0;
    }
}
