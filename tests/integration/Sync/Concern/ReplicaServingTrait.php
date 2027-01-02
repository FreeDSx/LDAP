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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\NoticeOfDisconnectException;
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

    abstract protected function tryReadFromReplica(string $dn): ?Entry;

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
            fn(): bool => $this->isServed(static fn(LdapClient $manager): bool => $manager->read(
                ConfigDn::DataSync->value,
                [DataSyncMarker::BASE],
            )?->has(DataSyncMarker::BASE) === true),
            $timeoutSeconds,
        );

        if (!$isReady) {
            self::fail('The replica did not complete a refresh of its data in time.');
        }
    }

    protected function waitForReplica(string $dn): ?Entry
    {
        return self::pollFor(
            fn(): ?Entry => $this->tryReadFromReplica($dn),
            static fn(?Entry $entry): bool => $entry !== null,
        );
    }

    /**
     * @throws NoticeOfDisconnectException
     * @throws OperationException
     */
    protected function replicaServes(): bool
    {
        return $this->isServed(static function (LdapClient $manager): bool {
            $manager->read('dc=foo,dc=bar');

            return true;
        });
    }

    /**
     * @param callable(LdapClient): bool $check
     *
     * @throws NoticeOfDisconnectException
     * @throws OperationException
     */
    private function isServed(callable $check): bool
    {
        try {
            return $this->asManager($check);
        } catch (OperationException|NoticeOfDisconnectException $e) {
            // A replica that takes the schema of its provider ends a search in progress.
            if ($e->getCode() !== ResultCode::UNAVAILABLE) {
                throw $e;
            }

            return false;
        }
    }
}
