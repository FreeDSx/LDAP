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
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarkerInitializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class DataSyncMarkerInitializerTest extends TestCase
{
    #[DataProvider('notReplicaProvider')]
    public function test_a_server_starting_as_anything_but_a_replica_forgets_a_completed_data_sync(
        ReplicationConfig $replication,
    ): void {
        $marker = $this->createMock(DataSyncMarker::class);
        $marker
            ->expects(self::once())
            ->method('clear');

        (new DataSyncMarkerInitializer(
            $marker,
            $replication,
        ))->initialize();
    }

    public function test_a_replica_keeps_its_completed_data_sync(): void
    {
        $marker = $this->createMock(DataSyncMarker::class);
        $marker
            ->expects(self::never())
            ->method('clear');

        (new DataSyncMarkerInitializer(
            $marker,
            new ReplicationConfig(
                new NodeId('edge1'),
                consumer: new ConsumerConfig(new ClientOptions()),
            ),
        ))->initialize();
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
}
