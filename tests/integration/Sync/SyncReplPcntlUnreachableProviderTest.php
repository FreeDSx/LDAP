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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\Group;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;

use function array_map;
use function exec;
use function in_array;
use function posix_kill;
use function sprintf;

use const SIGKILL;

/**
 * A replica with no provider to reach, under the PCNTL runner.
 */
#[Group('runner-twin-pcntl')]
final class SyncReplPcntlUnreachableProviderTest extends SyncReplUnreachableProviderTestCase
{
    use PcntlRunnerTrait;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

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

    public function test_a_replica_whose_process_dies_is_started_again_and_its_failure_and_restart_counted(): void
    {
        $this->createServerProcess(
            'tcp',
            static::serverArgs(),
        );
        $running = $this->waitForReplicaMonitor(self::replicaStateIs('retrying'));

        foreach ($this->serverChildPids() as $pid) {
            posix_kill(
                $pid,
                SIGKILL,
            );
        }
        $this->waitForServerOutput(ServerEvent::TaskRestarted->messageTemplate());
        $monitor = $this->waitForReplicaMonitor(static fn(Entry $monitor): bool => in_array(
            'replica-sync=1',
            $monitor->get('taskRestartsByName')?->getValues() ?? [],
            true,
        ));

        self::assertSame(
            [true, true, true],
            [
                in_array(
                    'replica-sync=running',
                    $running->get('taskStateByName')?->getValues() ?? [],
                    true,
                ),
                in_array(
                    'replica-sync=1',
                    $monitor->get('taskFailuresByName')?->getValues() ?? [],
                    true,
                ),
                in_array(
                    'replica-sync=running',
                    $monitor->get('taskStateByName')?->getValues() ?? [],
                    true,
                ),
            ],
        );
        self::assertSame(
            'retrying',
            $this->waitForReplicaMonitor(self::replicaStateIs('retrying'))->get('replicaState')?->firstValue(),
        );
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
