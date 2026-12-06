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

namespace Tests\Integration\FreeDSx\Ldap\Sync\Concern;

use Closure;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use Tests\Support\FreeDSx\Ldap\LdapServerCommand;
use Throwable;

use function json_encode;
use function microtime;
use function usleep;

/**
 * Reads the replica's state from cn=monitor, which the replica harness serves to its manager.
 */
trait ReplicaMonitorTrait
{
    abstract protected function buildClient(string $transport): LdapClient;

    /**
     * Polls cn=monitor until it satisfies the condition, failing once the timeout passes.
     *
     * @param Closure(Entry): bool $until
     */
    protected function waitForReplicaMonitor(
        Closure $until,
        float $timeoutSeconds = 15.0,
    ): Entry {
        $deadline = microtime(true) + $timeoutSeconds;
        $entry = null;

        do {
            $entry = $this->readReplicaMonitor() ?? $entry;
            if ($entry !== null && $until($entry)) {
                return $entry;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        self::fail('cn=monitor did not reach the expected state. Last read: ' . json_encode($entry?->toArray()));
    }

    protected static function replicaStateIs(string $state): Closure
    {
        return static fn(Entry $monitor): bool => $monitor->get('replicaState')?->firstValue() === $state;
    }

    private function readReplicaMonitor(): ?Entry
    {
        try {
            $client = $this->buildClient('tcp');
            $client->bind(
                LdapServerCommand::MANAGER_DN,
                LdapServerCommand::MANAGER_PASSWORD,
            );
            $entry = $client->read('cn=monitor');
            $client->unbind();

            return $entry;
        } catch (Throwable) {
            return null;
        }
    }
}
