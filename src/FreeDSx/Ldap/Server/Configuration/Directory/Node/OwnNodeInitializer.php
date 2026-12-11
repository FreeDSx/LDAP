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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DrainableWritesInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Utility\Uuid;

/**
 * Registers a provider as a read-write node on its first start, and keeps it one on every later start.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OwnNodeInitializer implements DirectoryInitializerInterface
{
    public function __construct(
        private WriteEntryInterface $writes,
        private ReadEntryInterface $storage,
        private ReplicationConfig $replication,
        private EventLogger $events,
    ) {}

    public function initialize(): void
    {
        $id = $this->replication->getId();

        // A replica is registered by its provider, which is where the topology is kept.
        if ($id === null || !$this->replication->isProvider()) {
            return;
        }

        try {
            $this->register(NodeEntry::build(
                $id,
                NodeRole::ReadWrite,
            ));
        } finally {
            $this->drainWrites();
        }
    }

    private function register(Entry $own): void
    {
        try {
            $this->writes->insert($own->set(
                AttributeTypeOid::NAME_ENTRY_UUID,
                Uuid::v4(),
            ));
        } catch (EntryAlreadyExistsException) {
            $this->keepReadWrite($own->getDn());
        }
    }

    /**
     * A promoted replica keeps its name, but not the password it bound to its provider with.
     */
    private function keepReadWrite(Dn $dn): void
    {
        $stored = $this->storage->find($dn->normalize());
        $role = $stored?->get(NodeEntry::ATTRIBUTE_ROLE)?->firstValue();

        if ($stored === null || $role === NodeRole::ReadWrite->value) {
            return;
        }

        $this->writes->store(self::withoutPasswords($stored)->set(
            NodeEntry::ATTRIBUTE_ROLE,
            NodeRole::ReadWrite->value,
        ));
        $this->events->record(
            ServerEvent::NodeTakenOver,
            [EventContext::DN => $stored->getDn()->toString()],
        );
    }

    /**
     * Removed under every attribute option, as a bind reads the password whatever options it carries.
     */
    private static function withoutPasswords(Entry $entry): Entry
    {
        $password = new Attribute(AttributeTypeOid::NAME_USER_PASSWORD);

        foreach ($entry->getAttributes() as $attribute) {
            if ($attribute->equals($password)) {
                $entry->reset($attribute);
            }
        }

        return $entry;
    }

    private function drainWrites(): void
    {
        if ($this->writes instanceof DrainableWritesInterface) {
            $this->writes->drainWrites();
        }
    }
}
