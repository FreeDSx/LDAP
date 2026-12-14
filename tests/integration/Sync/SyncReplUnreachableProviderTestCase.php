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
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaMonitorTrait;

use function in_array;
use function microtime;

use const SIGTERM;

/**
 * A read-only replica whose provider is not running.
 */
abstract class SyncReplUnreachableProviderTestCase extends ServerTestCase
{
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
}
