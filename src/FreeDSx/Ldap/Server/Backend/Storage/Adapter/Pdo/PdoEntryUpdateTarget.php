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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\EntryUpdateTarget;

/**
 * The original entry and its row identity as read under the write lock.
 *
 * @internal
 */
final readonly class PdoEntryUpdateTarget extends EntryUpdateTarget
{
    /**
     * @param array<string, list<string>>|null $linkedValues Null when the projection did not load every forward link.
     */
    public function __construct(
        Entry $entry,
        public int $entryId,
        public int $namingContextId,
        public string $entryUuid,
        public ?array $linkedValues,
        public bool $hasPendingLinks,
    ) {
        parent::__construct($entry);
    }
}
