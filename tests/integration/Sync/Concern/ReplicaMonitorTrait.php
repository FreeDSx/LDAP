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
use Throwable;

use function json_encode;
use function microtime;
use function usleep;

/**
 * Reads the replica's state from cn=monitor, which the replica harness serves to its manager.
 */
trait ReplicaMonitorTrait
{
    /**
     * @template T
     *
     * @param callable(LdapClient): T $work
     *
     * @return T
     */
    abstract protected function asManager(callable $work): mixed;

    abstract protected function isServerRunning(): bool;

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
            // Also reads the log, which a process on macOS can otherwise block on.
        } while ($this->isServerRunning() && microtime(true) < $deadline);

        self::fail('cn=monitor did not reach the expected state. Last read: ' . json_encode($entry?->toArray()));
    }

    protected static function replicaStateIs(string $state): Closure
    {
        return static fn(Entry $monitor): bool => $monitor->get('replicaState')?->firstValue() === $state;
    }

    private function readReplicaMonitor(): ?Entry
    {
        try {
            return $this->asManager(static fn(LdapClient $manager): ?Entry => $manager->read('cn=monitor'));
        } catch (Throwable) {
            return null;
        }
    }
}
