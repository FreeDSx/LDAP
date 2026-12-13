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

namespace Tests\Integration\FreeDSx\Ldap\Sync;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Initialization\ServerInitialization;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function sys_get_temp_dir;
use function uniqid;
use function unlink;

final class ReplicaUpstreamStartupTest extends TestCase
{
    use RequiresExtensionsTrait;

    private string $database;

    protected function setUp(): void
    {
        $this->database = sys_get_temp_dir() . '/freedsx_replica_upstream_' . uniqid() . '.sqlite';
    }

    protected function tearDown(): void
    {
        foreach ([$this->database, $this->database . '-wal', $this->database . '-shm'] as $file) {
            @unlink($file);
        }
    }

    public function test_a_replica_that_does_not_bind_as_its_own_node_is_refused_at_startup(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $consumer = (new ConsumerConfig(new ClientOptions()))
            ->setRequireUpstreamConfidentiality(false)
            ->setBind(Operations::bind(
                'cn=user,dc=example,dc=com',
                'secret',
            ));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The replica does not bind to its primary as its own node.');

        $this->start($consumer);
    }

    public function test_a_replica_that_does_not_verify_its_primary_is_refused_at_startup(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $consumer = (new ConsumerConfig((new ClientOptions())
            ->setUseSsl(true)
            ->setSslValidateCert(false)))
            ->setBind(Operations::bind(
                'cn=replica,' . ConfigDn::Nodes->value,
                'secret',
            ));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('The primary certificate is not verified.');

        $this->start($consumer);
    }

    private function start(ConsumerConfig $consumer): void
    {
        $options = (new ServerOptions(DatabaseConfig::forSqlite(
            $this->database,
            ['dc=example,dc=com'],
        )))->setReplicationConfig(ReplicationConfig::forReplica(
            new NodeId('replica'),
            $consumer,
        ));

        Container::forServer($options)
            ->get(ServerInitialization::class)
            ->start();
    }
}
