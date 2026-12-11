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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Initialization\Requirement\ReplicaCheckpointRequirement;
use FreeDSx\Ldap\Server\System\Files\AtomicFile;
use FreeDSx\Ldap\Server\System\Files\FileException;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\FileReplicationCheckpoint;
use PHPUnit\Framework\TestCase;

use function sys_get_temp_dir;
use function uniqid;

final class ReplicaCheckpointRequirementTest extends TestCase
{
    public function test_a_checkpoint_file_whose_directory_is_missing_is_refused(): void
    {
        $subject = new ReplicaCheckpointRequirement(new ConsumerConfig(
            new ClientOptions(),
            new FileReplicationCheckpoint(AtomicFile::fromPath(
                sys_get_temp_dir() . '/freedsx-missing-' . uniqid() . '/replica.cookie',
            )),
        ));

        $this->expectException(FileException::class);

        $subject->assertMet();
    }

    public function test_a_checkpoint_kept_in_memory_is_met(): void
    {
        $subject = new ReplicaCheckpointRequirement(new ConsumerConfig(new ClientOptions()));

        $this->expectNotToPerformAssertions();

        $subject->assertMet();
    }
}
