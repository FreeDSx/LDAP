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
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Initialization\ServerInitialization;
use FreeDSx\Ldap\Server\System\Files\AtomicFile;
use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\FileReplicationCheckpoint;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;

use function sprintf;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;

final class ReplicaCheckpointStartupTest extends TestCase
{
    use RequiresExtensionsTrait;

    private string $database;

    protected function setUp(): void
    {
        $this->database = sys_get_temp_dir() . '/freedsx_replica_checkpoint_' . uniqid() . '.sqlite';
    }

    protected function tearDown(): void
    {
        foreach ([$this->database, $this->database . '-wal', $this->database . '-shm'] as $file) {
            @unlink($file);
        }
    }

    public function test_a_replica_whose_checkpoint_directory_is_missing_is_refused_at_startup(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $checkpoint = sys_get_temp_dir() . '/freedsx-missing-' . uniqid() . '/replica.cookie';
        $consumer = new ConsumerConfig(
            new ClientOptions(),
            new FileReplicationCheckpoint(AtomicFile::fromPath($checkpoint)),
        );
        $consumer->setRequireUpstreamConfidentiality(false);
        $options = (new ServerOptions(DatabaseConfig::forSqlite(
            $this->database,
            ['dc=example,dc=com'],
        )))->setReplicationConfig(ReplicationConfig::forReplica(
            new NodeId('replica'),
            $consumer,
        ));

        $this->expectExceptionObject(new FileException(sprintf(
            'The directory of the replication checkpoint at "%s" is missing or not writable.',
            $checkpoint,
        )));

        Container::forServer($options)->get(ServerInitialization::class)->start();
    }
}
