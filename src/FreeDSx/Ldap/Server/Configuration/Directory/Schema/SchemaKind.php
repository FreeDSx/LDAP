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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\InitialEntryKindInterface;

use function array_map;

/**
 * The schema sets as a kind of entry the directory stores.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaKind implements InitialEntryKindInterface
{
    public function __construct(
        private StoredSchemas $stored,
        private InitialSchemas $initial,
        private InitialSchemas $defaults,
    ) {}

    public function container(): ConfigDn
    {
        return ConfigDn::Schemas;
    }

    public function objectClass(): string
    {
        return SchemaEntry::OBJECT_CLASS;
    }

    public function configured(): array
    {
        return array_map(
            SchemaEntry::build(...),
            $this->initial->sets(),
        );
    }

    public function defaults(): array
    {
        return array_map(
            SchemaEntry::build(...),
            $this->defaults->sets(),
        );
    }

    /**
     * @throws UnreadableEntryException when any set cannot be read
     */
    public function hasStored(): bool
    {
        return $this->stored->read() !== [];
    }

    /**
     * @throws UnreadableEntryException when any set cannot be read
     */
    public function stored(): array
    {
        return array_map(
            SchemaEntry::build(...),
            $this->stored->read(),
        );
    }

    /**
     * What the definitions may hold was checked when the schema the server starts with was put together.
     */
    public function assertValid(Entry $entry): void
    {
        try {
            SchemaEntry::read($entry);
        } catch (InvalidArgumentException $e) {
            throw new OperationException(
                $e->getMessage(),
                ResultCode::CONSTRAINT_VIOLATION,
                $e,
            );
        }
    }
}
