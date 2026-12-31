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

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\UnreadableEntryException;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ListEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Backend\Storage\StorageListOptions;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\InitialEntryInitializer;

use function strcmp;
use function usort;

/**
 * Reads every schema set the directory stores.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StoredSchemas
{
    public function __construct(
        private ReadEntryInterface $reads,
        private ListEntryInterface $lists,
    ) {}

    /**
     * @return list<SchemaSet> Ordered by name to keep the definitions in the same order on every server.
     *
     * @throws UnreadableEntryException when any set cannot be read
     */
    public function read(): array
    {
        $sets = [];
        $options = StorageListOptions::matchAll(
            ConfigDn::Schemas->dn()->normalize(),
            subtree: false,
            projection: EntryProjection::unbounded(),
        );

        foreach ($this->lists->list($options)->entries() as $entry) {
            try {
                $sets[] = SchemaEntry::read($entry);
            } catch (InvalidArgumentException $e) {
                throw new UnreadableEntryException(
                    $entry->getDn(),
                    $e,
                );
            }
        }

        usort(
            $sets,
            static fn(SchemaSet $a, SchemaSet $b): int => strcmp(
                $a->name,
                $b->name,
            ),
        );

        return $sets;
    }

    /**
     * Whether an earlier start stored the configured sets, even when none are left.
     */
    public function isInitialized(): bool
    {
        $container = $this->reads->find(ConfigDn::Schemas->dn()->normalize());

        return $container !== null
            && InitialEntryInitializer::isMarked(
                $container,
                SchemaEntry::OBJECT_CLASS,
            );
    }
}
