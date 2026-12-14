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

use PHPUnit\Framework\Attributes\Group;

use function array_map;
use function exec;
use function posix_kill;
use function sprintf;

use const SIGKILL;

/**
 * A replica with no provider to reach, under the PCNTL runner.
 */
#[Group('runner-twin-pcntl')]
final class SyncReplPcntlUnreachableProviderTest extends SyncReplUnreachableProviderTestCase
{
    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('pcntl')) {
            return;
        }

        static::initSharedServer(
            'ldap-replica',
            'tcp',
            static::serverArgs(),
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function test_a_replica_whose_process_dies_is_shown_as_stopped(): void
    {
        $this->createServerProcess(
            'tcp',
            static::serverArgs(),
        );
        $this->waitForReplicaMonitor(self::replicaStateIs('retrying'));

        foreach ($this->serverChildPids() as $pid) {
            posix_kill(
                $pid,
                SIGKILL,
            );
        }
        $this->waitForServerOutput('A background task failed.');
        $monitor = $this->waitForReplicaMonitor(self::replicaStateIs('stopped'));

        self::assertNotNull($monitor->get('replicaLastFailureTime'));
    }

    /**
     * @return list<int>
     */
    private function serverChildPids(): array
    {
        $pids = [];
        exec(
            sprintf(
                'pgrep -P %d',
                $this->serverPid(),
            ),
            $pids,
        );

        return array_map(
            static fn(string $pid): int => (int) $pid,
            $pids,
        );
    }
}
