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
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaMonitorTrait;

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
                && (int) $monitor->get('replicaConsecutiveFailures')?->firstValue() >= 2,
        );

        self::assertNotNull($monitor->get('replicaLastFailureTime'));
        self::assertNull($monitor->get('replicaLastSuccessTime'));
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
