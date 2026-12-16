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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Replica;

use Closure;
use DateTimeImmutable;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer\WriterQueueInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Rules\PasswordLockoutRules;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;

/**
 * Serializes replica password-state writes through the storage's single writer coroutine; reads run in place.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class SerializingReplicaPasswordStateStore implements ReplicaPasswordStateStoreInterface
{
    public function __construct(
        private ReplicaPasswordStateStoreInterface $store,
        private WriterQueueInterface $queue,
    ) {}

    public function load(string $uuid): ReplicaPasswordState
    {
        return $this->store->load($uuid);
    }

    /**
     * @param callable(ReplicaPasswordState): OperationalChanges $merge
     */
    public function atomicMutate(
        string $uuid,
        ?DateTimeImmutable $version,
        callable $merge,
    ): bool {
        return $this->submit(fn(): bool => $this->store->atomicMutate(
            $uuid,
            $version,
            $merge,
        ));
    }

    public function listUnforwarded(int $limit = 100): array
    {
        return $this->store->listUnforwarded($limit);
    }

    public function markForwarded(
        string $uuid,
        int $sequence,
        ?PrimaryPosition $acknowledged,
    ): void {
        $this->submit(fn() => $this->store->markForwarded(
            $uuid,
            $sequence,
            $acknowledged,
        ));
    }

    public function recordSyncedThrough(PrimaryPosition $position): void
    {
        $this->submit(fn() => $this->store->recordSyncedThrough($position));
    }

    public function discardIfSuperseded(
        string $uuid,
        UserPasswordState $authoritative,
        PasswordLockoutRules $lockout = new PasswordLockoutRules(),
    ): void {
        $this->submit(fn() => $this->store->discardIfSuperseded(
            $uuid,
            $authoritative,
            $lockout,
        ));
    }

    /**
     * Runs directly when the writer is already executing, since submitting there would block the writer on itself.
     *
     * @template TResult
     *
     * @param Closure(): TResult $write
     *
     * @return TResult
     */
    private function submit(Closure $write): mixed
    {
        return $this->queue->isWriter()
            ? $write()
            : $this->queue->run($write);
    }
}
