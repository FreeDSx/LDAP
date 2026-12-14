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

use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\Group;

use function array_map;
use function exec;
use function file_put_contents;
use function posix_kill;
use function sprintf;
use function str_contains;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;

use const SIGHUP;
use const SIGKILL;
use const SIGTERM;

/**
 * A read-only replica under the Swoole runner.
 */
#[Group('runner-twin-swoole')]
final class SyncReplSwooleReplicaTest extends SyncReplReplicaTestCase
{
    public static function setUpBeforeClass(): void
    {
        if (!extension_loaded('swoole')) {
            return;
        }

        static::initSharedServer(
            'ldap-replica',
            'tcp',
            [
                ...static::runnerArgs(),
                '--monitor',
            ],
        );
    }

    public static function tearDownAfterClass(): void
    {
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->requireSwoole();

        parent::setUp();
    }

    public function test_a_replica_worker_respawned_while_waiting_for_a_reload_still_syncs(): void
    {
        $flagFile = sys_get_temp_dir() . '/freedsx_replica_reload_' . uniqid(
            '',
            true,
        );
        file_put_contents(
            $flagFile,
            'reloaded',
        );
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--workers=2',
                '--log',
                '--reload-flag-file=' . $flagFile,
            ],
        );

        try {
            $workers = $this->replicaWorkerPids();
            posix_kill(
                $workers[0],
                SIGHUP,
            );
            $this->waitForServerOutputCount(
                'Server configuration reloaded',
                2,
            );

            file_put_contents(
                $flagFile,
                'invalid',
            );
            $output = '';
            foreach ($workers as $pid) {
                posix_kill(
                    $pid,
                    SIGKILL,
                );
                $output .= $this->waitForServerOutput(ServerEvent::ReloadNotAdopted->messageTemplate());
            }
            if (!str_contains($output, ServerEvent::ReplicaSyncStarted->messageTemplate())) {
                $output .= $this->waitForServerOutput(ServerEvent::ReplicaSyncStarted->messageTemplate());
            }

            self::assertStringContainsString(
                ServerEvent::ReplicaSyncStarted->messageTemplate(),
                $output,
            );
        } finally {
            @unlink($flagFile);
        }
    }

    public function test_a_pooled_replica_exits_on_shutdown_while_the_provider_it_started_still_runs(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--workers=2',
            ],
        );

        $this->sendServerSignal(SIGTERM);
        $this->waitForServerExit(10.0);

        self::assertSame(
            0,
            $this->serverExitCode(),
        );
    }

    protected static function runnerArgs(): array
    {
        return ['--runner=swoole'];
    }

    /**
     * The pool's workers, which share the replica's command line where the provider it spawned does not.
     *
     * @return list<int>
     */
    private function replicaWorkerPids(): array
    {
        $pids = [];
        exec(
            sprintf(
                'pgrep -P %d -f ldap-replica',
                $this->serverPid(),
            ),
            $pids,
        );

        return array_map(
            intval(...),
            $pids,
        );
    }
}
