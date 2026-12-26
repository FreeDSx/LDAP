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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\InvalidDnSyntaxException;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DnKeyRebuilderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\IndexRebuild\IndexRebuildStepsInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NamingContextKeyStoreInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnKeyCollisionException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\DnTooLongException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutsideNamingContextException;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;
use FreeDSx\Ldap\Server\Backend\Storage\Paging\PageCursor;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;

/**
 * Rebuilds every stored DN key and secondary index; run it after enabling substring indexing on an existing directory, changing the indexed attributes, changing an attribute's matching rules, changing the declared naming contexts, or upgrading to a release that changes how DNs or values are normalized.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class EntryIndexReindexer
{
    /**
     * Entry names read at a time, which bounds what a reindex holds whatever the size of the directory.
     */
    private const DEFAULT_PAGE_SIZE = 500;

    /**
     * @throws InvalidArgumentException when the page size is below one
     */
    public function __construct(
        private ReadEntryInterface $reader,
        private ListEntryInterface $lister,
        private WriteEntryInterface $writer,
        private TransactionalWriteInterface $transaction,
        private DnKeyRebuilderInterface $dnKeys,
        private NamingContextKeyStoreInterface $contextKeys,
        private IndexRebuildStepsInterface $steps,
        private int $pageSize = self::DEFAULT_PAGE_SIZE,
    ) {
        if ($this->pageSize < 1) {
            throw new InvalidArgumentException('The reindex page size must be at least 1.');
        }
    }

    /**
     * Rebuild the DN keys, then re-store every entry in the same transaction via raw storage: the indexes are rebuilt while operational attributes are preserved verbatim and no change is journaled.
     *
     * @throws DnKeyCollisionException when two entries' DNs now share one key
     * @throws DnTooLongException when a rebuilt DN key exceeds what the storage holds
     * @throws InvalidDnSyntaxException when a stored DN no longer parses
     * @throws OutsideNamingContextException when a stored entry lies outside every declared naming context
     */
    public function reindex(): void
    {
        $this->transaction->atomic(function (): void {
            // Rebuilt first: every entry below is listed and read by its DN key.
            $this->dnKeys->rebuild();
            // Each re-stored entry takes the key of the declared context its DN falls in.
            $this->contextKeys->mint();
            $this->steps->beforeRestore();

            $after = null;
            do {
                [$listed, $after] = $this->page($after);
                $this->restore($listed);
            } while ($after !== null);

            $this->contextKeys->dropUnused();
        });

        $this->steps->afterCommit();
    }

    /**
     * @param list<Dn> $listed
     */
    private function restore(array $listed): void
    {
        foreach ($listed as $dn) {
            // re-indexing leaves links alone and never has to read them.
            $entry = $this->reader->find(
                $dn,
                new EntryProjection(linkCap: 0),
            );
            if ($entry === null) {
                continue;
            }

            $this->writer->store(
                $entry,
                rebuildIndexes: true,
                links: LinkDelta::untouched(),
            );
        }
    }

    /**
     * @return array{list<Dn>, ?PageCursor} the page, and where the next one starts when there is one
     */
    private function page(?PageCursor $after): array
    {
        // A list from the root carries no naming-context key and reaches an entry still under a context's former key.
        $fetched = $this->lister->list(StorageListOptions::forSubtreePage(
            new Dn(''),
            $this->pageSize,
            $after,
        ))->fetched();

        $listed = [];
        foreach ($fetched as $found) {
            $listed[] = $found->entry->getDn();
        }
        $batch = $fetched->getReturn();

        return [
            $listed,
            $batch === null || $batch->isExhausted()
                ? null
                : $batch->cursor,
        ];
    }
}
