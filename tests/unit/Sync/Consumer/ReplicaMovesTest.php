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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\ServerOwnedContextException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\ReplicaMoves;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ReplicaMovesTest extends TestCase
{
    private const UUID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    private InMemoryStorage $storage;

    private ReplicaMoves $subject;

    protected function setUp(): void
    {
        $container = Container::forServer(TestServerOptions::unvalidatedCore());
        $this->storage = $container->get(InMemoryStorage::class);
        $this->subject = new ReplicaMoves(
            $this->storage,
            $this->storage,
            $this->storage,
            NamingContextRegistry::forServer([new Dn('dc=example,dc=com')]),
            new AttributeTypeSpelling($container->get(ServerOptions::class)->getSchema()),
        );
    }

    public function test_relocating_an_entry_held_within_the_servers_own_configuration_is_refused(): void
    {
        $this->storage->store(Entry::fromArray(
            ConfigDn::Root->value,
            [
                'cn' => ['config'],
                'entryUUID' => ['dddddddd-dddd-4ddd-8ddd-dddddddddddd'],
            ],
        ));
        $this->storage->store(Entry::fromArray(
            'cn=server,cn=config',
            [
                'cn' => ['server'],
                'entryUUID' => [self::UUID],
            ],
        ));

        try {
            $this->subject->relocate(
                self::UUID,
                new Dn('cn=server,dc=example,dc=com'),
            );
            self::fail('Expected the move out of cn=config to be refused.');
        } catch (ServerOwnedContextException) {
        }

        self::assertNotNull($this->storage->find((new Dn('cn=server,cn=config'))->normalize()));
    }
}
