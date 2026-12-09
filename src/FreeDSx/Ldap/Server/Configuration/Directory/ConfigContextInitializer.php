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

use FreeDSx\Ldap\Server\Backend\Storage\Capability\DrainableWritesInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Initialization\DirectoryInitializerInterface;

/**
 * Rewrites the cn=config entries projected from the server's configuration, one way, each time the server starts.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ConfigContextInitializer implements DirectoryInitializerInterface
{
    public function __construct(
        private ConfigContextBuilder $builder,
        private WriteEntryInterface $writes,
    ) {}

    public function initialize(): void
    {
        try {
            // A fixed DN and entryUUID make each store an idempotent upsert against the current configuration.
            foreach ($this->builder->build() as $entry) {
                $this->writes->store(
                    $entry,
                    rebuildIndexes: true,
                );
            }
        } finally {
            $this->drainWrites();
        }
    }

    private function drainWrites(): void
    {
        if ($this->writes instanceof DrainableWritesInterface) {
            $this->writes->drainWrites();
        }
    }
}
