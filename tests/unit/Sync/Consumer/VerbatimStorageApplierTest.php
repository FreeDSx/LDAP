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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\NoDeferredLinks;
use FreeDSx\Ldap\Server\Backend\Storage\Link\ServerOwnedLinkTargets;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Sync\Consumer\LinkedValueFilter;
use FreeDSx\Ldap\Sync\Consumer\ReplicaMoves;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\VerbatimStorageApplier;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Sync\VerbatimStorageApplierTests;

final class VerbatimStorageApplierTest extends TestCase
{
    use VerbatimStorageApplierTests;

    protected function setUp(): void
    {
        $container = Container::forServer(TestServerOptions::unvalidatedCore());
        $schema = $container->get(ServerOptions::class)->getSchema();
        $linked = $container->get(LinkedAttributes::class);
        $storage = $container->get(InMemoryStorage::class);
        $namingContexts = NamingContextRegistry::forServer([new Dn('dc=example,dc=com')]);
        $this->reader = $storage;
        $this->writer = $storage;
        $this->subject = new VerbatimStorageApplier(
            $storage,
            $storage,
            $storage,
            $storage,
            new ReplicaMoves(
                $storage,
                $storage,
                $storage,
                $namingContexts,
                new AttributeTypeSpelling($schema),
            ),
            new NoDeferredLinks(),
            new LinkedValueFilter(
                $linked,
                new ServerOwnedLinkTargets(
                    $namingContexts,
                    $linked,
                    new AttributeTypeSpelling($schema),
                ),
            ),
            $namingContexts,
            $this->recordingEventLogger(),
        );
    }
}
