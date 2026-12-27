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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Consumer\Readiness;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\SharedSyncState;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use FreeDSx\Ldap\Sync\Consumer\Readiness\SyncStateInitializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class SyncStateInitializerTest extends TestCase
{
    private DataSyncMarker $data;

    private SharedSyncState $shared;

    protected function setUp(): void
    {
        $storage = EntryFixture::inMemoryStorage();
        $this->data = new DataSyncMarker(
            $storage,
            $storage,
        );
        $this->shared = new SharedSyncState(
            $storage,
            $storage,
        );
        $this->data->write(new DataSyncScope(
            new Dn('dc=foo,dc=bar'),
            '(objectClass=*)',
        ));
        $this->shared->write('cookie');
        $this->shared->markComplete();
    }

    #[DataProvider('notReplicaProvider')]
    public function test_a_server_starting_as_anything_but_a_replica_forgets_where_both_syncs_stood(
        ReplicationConfig $replication,
    ): void {
        $this->initializeAs($replication);

        self::assertSame(
            [
                true,
                null,
                false,
            ],
            [
                $this->data->read() === null,
                $this->shared->read(),
                $this->shared->isComplete(),
            ],
        );
    }

    public function test_a_replica_keeps_where_both_syncs_stood(): void
    {
        $this->initializeAs(new ReplicationConfig(
            new NodeId('edge1'),
            consumer: new ConsumerConfig(new ClientOptions()),
        ));

        self::assertSame(
            [
                false,
                'cookie',
                true,
            ],
            [
                $this->data->read() === null,
                $this->shared->read(),
                $this->shared->isComplete(),
            ],
        );
    }

    /**
     * @return array<string, array{ReplicationConfig}>
     */
    public static function notReplicaProvider(): array
    {
        return [
            'a standalone server' => [new ReplicationConfig()],
            'a provider' => [ReplicationConfig::forProvider(new NodeId('primary'))],
        ];
    }

    private function initializeAs(ReplicationConfig $replication): void
    {
        (new SyncStateInitializer(
            $this->data,
            $this->shared,
            $replication,
        ))->initialize();
    }
}
