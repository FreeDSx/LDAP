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
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\TaskProcess;
use PHPUnit\Framework\Attributes\Group;

use function array_map;
use function escapeshellarg;
use function exec;
use function file_put_contents;
use function posix_kill;
use function preg_quote;
use function sprintf;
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

    public function test_a_replica_task_process_respawned_while_the_workers_wait_for_a_reload_restarts_its_tasks(): void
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
            foreach ($workers as $pid) {
                posix_kill(
                    $pid,
                    SIGKILL,
                );
                $this->waitForServerOutput(ServerEvent::ReloadNotAdopted->messageTemplate());
            }
            foreach ($this->taskProcessPids() as $pid) {
                posix_kill(
                    $pid,
                    SIGKILL,
                );
            }
            $output = $this->waitForServerOutput(ServerEvent::TaskRestarted->messageTemplate());
            $this->sendServerSignal(SIGTERM);
            $output .= $this->waitForServerExit(10.0);

            self::assertMatchesRegularExpression(
                $this->taskFailurePattern(TaskFailedReason::Exited),
                $output,
            );
            self::assertDoesNotMatchRegularExpression(
                $this->taskFailurePattern(TaskFailedReason::Error),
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
            static::runnerArgs(),
        );

        $this->sendServerSignal(SIGTERM);
        $this->waitForServerExit(10.0);

        self::assertSame(
            0,
            $this->serverExitCode(),
        );
    }

    /**
     * A pool, which runs the replica's syncs in a process of their own that every serving worker follows.
     */
    protected static function runnerArgs(): array
    {
        return ['--runner=swoole', '--workers=2'];
    }

    private function taskFailurePattern(TaskFailedReason $reason): string
    {
        return sprintf(
            "/%s.* reason='%s'/",
            preg_quote(
                ServerEvent::TaskFailed->messageTemplate(),
                '/',
            ),
            $reason->value,
        );
    }

    /**
     * The pool's serving workers, which share the replica's command line where the provider and task process do not.
     *
     * @return list<int>
     */
    private function replicaWorkerPids(): array
    {
        return $this->childPidsMatching('ldap-replica');
    }

    /**
     * @return list<int>
     */
    private function taskProcessPids(): array
    {
        return $this->childPidsMatching(TaskProcess::TITLE);
    }

    /**
     * @return list<int>
     */
    private function childPidsMatching(string $commandLine): array
    {
        $pids = [];
        exec(
            sprintf(
                'pgrep -P %d -f %s',
                $this->serverPid(),
                escapeshellarg($commandLine),
            ),
            $pids,
        );

        return array_map(
            intval(...),
            $pids,
        );
    }
}
