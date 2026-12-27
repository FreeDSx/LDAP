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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\UnlockedRows;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigEntryWriter;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\OwnNodeInitializer;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class OwnNodeInitializerTest extends TestCase
{
    private const UUID = 'f5ddc0f1-0000-4000-8000-000000000009';

    private const OWN_DN = 'cn=provider,' . ConfigDn::Nodes->value;

    private InMemoryStorage $storage;

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage();
        $this->logger = new RecordingLogger();
    }

    public function test_a_provider_registers_itself_as_a_read_write_node(): void
    {
        $this->start(TestServerOptions::providerRole());

        self::assertSame(
            [['provider'], ['read-write']],
            [
                $this->node()?->get('cn')?->getValues(),
                $this->node()?->get('freeDSxNodeRole')?->getValues(),
            ],
        );
    }

    public function test_a_later_start_keeps_the_registration_without_a_warning(): void
    {
        $this->start(TestServerOptions::providerRole());
        $first = $this->node()?->getUuid();

        $this->start(TestServerOptions::providerRole());

        self::assertNotNull($first);
        self::assertSame(
            [$first, []],
            [
                $this->node()?->getUuid(),
                $this->takenOver(),
            ],
        );
    }

    public function test_a_read_only_node_under_its_id_is_taken_over_without_what_only_a_read_only_node_holds(): void
    {
        $this->storage->store(Entry::fromArray(
            self::OWN_DN,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxNode'],
                'cn' => ['provider'],
                'freeDSxNodeRole' => ['read-only'],
                'description' => ['once a replica'],
                'userPassword' => ['{SSHA}MTIzNDU2Nzg5MDEyMzQ1Njc4OTBzYWx0'],
                'userPassword;x-old' => ['{SSHA}MTIzNDU2Nzg5MDEyMzQ1Njc4OTBzYWx0'],
                'freeDSxNodeRotationRequested' => ['20261222120000Z'],
                'freeDSxNodeBindMechanism' => ['SCRAM-SHA-256'],
                'freeDSxCredentialAllowGroup' => ['cn=site,dc=foo,dc=bar'],
                'freeDSxCredentialAllowSubtree' => ['ou=site,dc=foo,dc=bar'],
                'freeDSxCredentialDenyGroup' => ['cn=admins,dc=foo,dc=bar'],
                'freeDSxCredentialDenySubtree;x-old' => ['ou=admins,dc=foo,dc=bar'],
                'entryUUID' => [self::UUID],
            ],
        ));

        $this->start(TestServerOptions::providerRole());

        self::assertSame(
            [
                ['read-write'],
                ['once a replica'],
                self::UUID,
                [false, false, false, false, false, false, false],
                [self::OWN_DN],
            ],
            [
                $this->node()?->get('freeDSxNodeRole')?->getValues(),
                $this->node()?->get('description')?->getValues(),
                $this->node()?->getUuid(),
                [
                    $this->node()?->has('userPassword'),
                    $this->node()?->has('freeDSxNodeRotationRequested'),
                    $this->node()?->has('freeDSxNodeBindMechanism'),
                    $this->node()?->has('freeDSxCredentialAllowGroup'),
                    $this->node()?->has('freeDSxCredentialAllowSubtree'),
                    $this->node()?->has('freeDSxCredentialDenyGroup'),
                    $this->node()?->has('freeDSxCredentialDenySubtree'),
                ],
                $this->takenOver(),
            ],
        );
    }

    public function test_a_disabled_read_only_node_under_its_id_is_taken_over_enabled(): void
    {
        $this->storage->store(Entry::fromArray(
            self::OWN_DN,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxNode'],
                'cn' => ['provider'],
                'freeDSxNodeRole' => ['read-only'],
                'pwdAccountLockedTime' => ['000001010000Z'],
                'pwdAccountLockedTime;x-old' => ['000001010000Z'],
                'entryUUID' => [self::UUID],
            ],
        ));

        $this->start(TestServerOptions::providerRole());

        self::assertFalse($this->node()?->has('pwdAccountLockedTime'));
    }

    #[DataProvider('otherRoleProvider')]
    public function test_a_server_that_is_no_provider_registers_nothing(ReplicationConfig $replication): void
    {
        $this->start($replication);

        self::assertSame(
            [],
            $this->storage->rootDnList(),
        );
    }

    /**
     * @return iterable<string, array{ReplicationConfig}>
     */
    public static function otherRoleProvider(): iterable
    {
        yield 'a replica' => [TestServerOptions::replicaRole()];
        yield 'a server with no role' => [new ReplicationConfig()];
    }

    private function start(ReplicationConfig $replication): void
    {
        (new OwnNodeInitializer(
            new ConfigEntryWriter(
                $this->storage,
                $this->storage,
                $this->storage,
                new UnlockedRows($this->storage),
            ),
            $this->storage,
            $replication,
            new EventLogger(
                $this->logger,
                EventLogPolicy::all(),
            ),
        ))->initialize();
    }

    private function node(): ?Entry
    {
        return $this->storage->find((new Dn(self::OWN_DN))->normalize());
    }

    /**
     * @return list<mixed>
     */
    private function takenOver(): array
    {
        return $this->logger->valuesOf(
            ServerEvent::NodeTakenOver,
            EventContext::DN,
        );
    }
}
