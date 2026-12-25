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
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\EntryAlreadyExistsException;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Utility\Uuid;

use function array_map;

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
        private ConfigEntryWriter $writes,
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

        $this->register(NodeEntry::build(
            $id,
            NodeRole::ReadWrite,
        ));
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

        $this->writes->store(self::withoutReadOnlyState($stored)->set(
            NodeEntry::ATTRIBUTE_ROLE,
            NodeRole::ReadWrite->value,
        ));
        $this->events->record(
            ServerEvent::NodeTakenOver,
            [EventContext::DN => $stored->getDn()->toString()],
        );
    }

    /**
     * Drops what only a node that binds to its provider holds, under every attribute option.
     */
    private static function withoutReadOnlyState(Entry $entry): Entry
    {
        $removed = [
            new Attribute(AttributeTypeOid::NAME_USER_PASSWORD),
            new Attribute(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            new Attribute(NodeEntry::ATTRIBUTE_ROTATION_REQUESTED),
            new Attribute(NodeEntry::ATTRIBUTE_BIND_MECHANISM),
            ...array_map(
                static fn(string $name): Attribute => new Attribute($name),
                NodeEntry::CREDENTIAL_POLICY,
            ),
        ];

        foreach ($entry->getAttributes() as $attribute) {
            foreach ($removed as $name) {
                if ($attribute->equals($name)) {
                    $entry->reset($attribute);
                }
            }
        }

        return $entry;
    }
}
