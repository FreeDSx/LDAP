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

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;

use function microtime;
use function usleep;

/**
 * Waits for a replica to adopt the shared configuration, before which it answers most operations unavailable.
 */
trait ReplicaServingTrait
{
    abstract protected function asManager(callable $work): mixed;

    protected function waitForReplicaServing(float $timeoutSeconds = 15.0): void
    {
        $deadline = microtime(true) + $timeoutSeconds;

        while (!$this->replicaServes()) {
            if (microtime(true) >= $deadline) {
                self::fail('The replica did not adopt the shared configuration in time.');
            }

            usleep(20_000);
        }
    }

    /**
     * Waits for the replica's data sync to complete a refresh, before which it answers an account's bind unavailable.
     */
    protected function waitForReplicaReady(float $timeoutSeconds = 15.0): void
    {
        $isReady = $this->pollUntil(
            fn(): bool => $this->asManager(static fn(LdapClient $manager): bool => $manager->read(
                ConfigDn::DataSync->value,
                [DataSyncMarker::BASE],
            )?->has(DataSyncMarker::BASE) === true),
            $timeoutSeconds,
        );

        if (!$isReady) {
            self::fail('The replica did not complete a refresh of its data in time.');
        }
    }

    /**
     * @param callable(): bool $condition
     */
    protected function pollUntil(
        callable $condition,
        float $timeoutSeconds = 25.0,
    ): bool {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            if ($condition()) {
                return true;
            }

            usleep(200_000);
        } while (microtime(true) < $deadline);

        return false;
    }

    /**
     * @throws OperationException
     */
    protected function replicaServes(): bool
    {
        try {
            $this->asManager(static fn(LdapClient $manager): mixed => $manager->read('dc=foo,dc=bar'));

            return true;
        } catch (OperationException $e) {
            if ($e->getCode() !== ResultCode::UNAVAILABLE) {
                throw $e;
            }

            return false;
        }
    }
}
