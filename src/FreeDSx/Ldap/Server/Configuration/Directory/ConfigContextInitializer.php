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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\DrainableWritesInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;
use FreeDSx\Ldap\Server\Utility\Uuid;

/**
 * Rewrites the cn=config entries projected from the server's configuration, one way, each time the server starts.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConfigContextInitializer implements DirectoryInitializerInterface
{
    public function __construct(
        private ConfigContextBuilder $builder,
        private WriteEntryInterface $writes,
        private ReadEntryInterface $storage,
    ) {}

    public function initialize(): void
    {
        try {
            foreach ($this->builder->build() as $entry) {
                $this->writes->store(
                    $this->withServerUuid($entry),
                    rebuildIndexes: true,
                );
            }
        } finally {
            $this->drainWrites();
        }
    }

    /**
     * The entry with the UUID it was first stored with, or a new one.
     */
    private function withServerUuid(Entry $entry): Entry
    {
        return $entry->set(
            AttributeTypeOid::NAME_ENTRY_UUID,
            $this->storage->find($entry->getDn()->normalize())?->getUuid() ?? Uuid::v4(),
        );
    }

    private function drainWrites(): void
    {
        if ($this->writes instanceof DrainableWritesInterface) {
            $this->writes->drainWrites();
        }
    }
}
