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
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaMonitorTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\SilentServer;
use Tests\Support\FreeDSx\Ldap\TestWorker;

use function in_array;
use function microtime;

use const SIGTERM;

/**
 * A read-only replica whose provider is not running.
 */
abstract class SyncReplUnreachableProviderTestCase extends ServerTestCase
{
    use PcntlRunnerTrait;
    use ReplicaMonitorTrait;

    public function setUp(): void
    {
        $this->setServerMode('ldap-replica');

        parent::setUp();
    }

    public function test_the_monitor_reports_a_replica_that_cannot_reach_its_provider(): void
    {
        $monitor = $this->waitForReplicaMonitor(
            static fn(Entry $monitor): bool => $monitor->get('replicaState')?->firstValue() === 'retrying'
                && (int) $monitor->get('replicaConsecutiveFailures')?->firstValue() >= 2
                && $monitor->get('sharedSyncState')?->firstValue() === 'retrying',
        );

        self::assertSame(
            [
                true,
                false,
                true,
                false,
            ],
            [
                $monitor->has('replicaLastFailureTime'),
                $monitor->has('replicaLastSuccessTime'),
                $monitor->has('sharedSyncLastFailureTime'),
                $monitor->has('sharedSyncLastSuccessTime'),
            ],
        );
    }

    public function test_each_failed_attempt_to_reach_the_provider_is_logged(): void
    {
        $marker = '[warning] ' . ServerEvent::ReplicaSyncFailed->messageTemplate();

        self::assertStringContainsString(
            $marker,
            $this->waitForServerOutput($marker),
        );
    }

    public function test_a_replica_stops_without_waiting_out_its_backoff_or_poll_interval(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::serverArgs(),
                '--reconnect-backoff=30',
                '--forward-interval=30',
            ],
        );
        $this->waitForReplicaMonitor(self::replicaStateIs('retrying'));

        $stoppedAt = microtime(true);
        $this->sendServerSignal(SIGTERM);
        $this->waitForServerExit(40.0);

        self::assertLessThan(
            5.0,
            microtime(true) - $stoppedAt,
        );
    }

    public function test_a_replica_stops_while_its_provider_leaves_a_bind_unanswered(): void
    {
        $this->stopServer();
        $provider = SilentServer::listen(TestWorker::port(TestWorker::OFFSET_PROVIDER));

        try {
            $this->createServerProcess(
                'tcp',
                static::serverArgs(),
            );
            $provider->waitForRequest();
            $this->requestServerShutdown();
            $this->waitForServerExit(10.0);

            self::assertFalse($this->isServerRunning());
        } finally {
            $provider->close();
        }
    }

    public function test_the_replicas_task_is_shown_running_and_logged_as_stopped_at_shutdown(): void
    {
        $this->createServerProcess(
            'tcp',
            static::serverArgs(),
        );
        $monitor = $this->waitForReplicaMonitor(static fn(Entry $monitor): bool => in_array(
            'replica-sync=running',
            $monitor->get('taskStateByName')?->getValues() ?? [],
            true,
        ));

        $this->sendServerSignal(SIGTERM);
        $output = $this->waitForServerExit(40.0);

        self::assertContains(
            'replica-sync=0',
            $monitor->get('taskFailuresByName')?->getValues() ?? [],
        );
        self::assertStringContainsString(
            ServerEvent::TaskStopped->messageTemplate(),
            $output,
        );
    }

    public function test_a_replica_that_never_synced_is_held_to_the_tls_its_own_initial_settings_require(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::serverArgs(),
                '--require-starttls',
            ],
        );
        $client = $this->buildClient('tcp');
        $refusedCode = $this->managerBindFailure($client);
        $client->startTls();

        self::assertSame(
            [ResultCode::CONFIDENTIALITY_REQUIRED, null],
            [$refusedCode, $this->managerBindFailure($client)],
        );
    }

    /**
     * @return list<string>
     */
    protected static function serverArgs(): array
    {
        return [
            '--provider-down',
            '--monitor',
            '--log',
        ];
    }

    private function managerBindFailure(LdapClient $client): ?int
    {
        try {
            $client->bind(
                AuthOptionGroup::MANAGER_DN,
                AuthOptionGroup::MANAGER_PASSWORD,
            );

            return null;
        } catch (BindException $e) {
            return $e->getCode();
        }
    }
}
