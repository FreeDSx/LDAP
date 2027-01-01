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

namespace FreeDSx\Ldap\Sync\Consumer\Schema;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Link\LinkDelta;

/**
 * Writes every index row of an entry again until a refresh completes under the schema now in use.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class IndexRebuildingWriter implements WriteEntryInterface
{
    public function __construct(
        private WriteEntryInterface $writer,
        private DataSyncSchema $schema,
    ) {}

    public function store(
        Entry $entry,
        bool $rebuildIndexes = false,
        LinkDelta $links = new LinkDelta(),
    ): void {
        $this->writer->store(
            $entry,
            $rebuildIndexes || $this->schema->isIndexOutdated(),
            $links,
        );
    }

    public function insert(Entry $entry): void
    {
        $this->writer->insert($entry);
    }

    public function renameSubtree(
        Dn $from,
        Dn $to,
    ): void {
        $this->writer->renameSubtree(
            $from,
            $to,
        );
    }

    public function remove(Dn $dn): void
    {
        $this->writer->remove($dn);
    }

    public function removeAll(array $targets): int
    {
        return $this->writer->removeAll($targets);
    }
}
