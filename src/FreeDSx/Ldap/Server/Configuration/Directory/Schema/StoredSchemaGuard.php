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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Schema;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaAdoptionInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * Keeps the stored schema sets ones the server can use together, inside a write's transaction.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredSchemaGuard
{
    public function __construct(
        private StoredSchemas $stored,
        private SchemaAssembly $assembly,
        private SchemaAdoptionInterface $storage,
        private RowLockableInterface $locks,
    ) {}

    /**
     * Lets one set be added at a time, and must run before the add reads anything.
     */
    public function lockToAdd(Dn $dn): void
    {
        if (!SchemaEntry::isSchema($dn)) {
            return;
        }

        $this->locks->lockForWrite([ConfigDn::Schemas->dn()->normalize()]);
    }

    /**
     * @throws OperationException when the entry is a set the server could not use beside those it stores
     */
    public function assertAddable(Entry $entry): void
    {
        if (!SchemaEntry::isSchema($entry->getDn())) {
            return;
        }

        try {
            $this->storage->assertAdoptable($this->assembly->withAdded(
                SchemaEntry::read($entry),
                $this->stored->read(),
            ));
        } catch (InvalidArgumentException $e) {
            throw new OperationException(
                $e->getMessage(),
                ResultCode::CONSTRAINT_VIOLATION,
                $e,
            );
        }
    }

    /**
     * Allows a delete only to repair stored sets the server cannot use.
     *
     * @throws OperationException
     */
    public function assertDeletable(Dn $dn): void
    {
        if (!SchemaEntry::isSchema($dn) || !$this->isUsable()) {
            return;
        }

        throw new OperationException(
            'A stored schema cannot be deleted.',
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }

    private function isUsable(): bool
    {
        try {
            $this->assembly->withStored($this->stored->read());
        } catch (UnreadableEntryException) {
            return false;
        }

        return true;
    }
}
