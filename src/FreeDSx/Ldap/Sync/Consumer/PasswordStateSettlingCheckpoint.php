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

namespace FreeDSx\Ldap\Sync\Consumer;

use FreeDSx\Ldap\Server\Logging\ExceptionLogging;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Sync\Consumer\Checkpoint\ReplicationCheckpointInterface;
use Psr\Log\LoggerInterface;
use RuntimeException;

/**
 * Wraps the data sync's checkpoint to tell the replica's password state how far the primary's changes are applied.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PasswordStateSettlingCheckpoint implements ReplicationCheckpointInterface
{
    public function __construct(
        private ReplicationCheckpointInterface $checkpoint,
        private ReplicaPasswordStateStoreInterface $passwordStateStore,
        private ?LoggerInterface $logger = null,
    ) {}

    public function read(): ?string
    {
        return $this->checkpoint->read();
    }

    /**
     * The position is recorded before the checkpoint, which is safe as a cookie arrives only once the changes it covers are applied.
     */
    public function write(string $cookie): void
    {
        $position = PrimaryPosition::fromCookie($cookie);
        if ($position !== null) {
            $this->recordSyncedThrough($position);
        }

        $this->checkpoint->write($cookie);
    }

    /**
     * Only the cookie is cleared, as the changes already applied keep the position they reached.
     */
    public function clear(): void
    {
        $this->checkpoint->clear();
    }

    /**
     * A position left unrecorded only keeps local state longer, which must not stop the sync.
     */
    private function recordSyncedThrough(PrimaryPosition $position): void
    {
        try {
            $this->passwordStateStore->recordSyncedThrough($position);
        } catch (RuntimeException $e) {
            $this->logger?->warning(
                'The sync position could not be recorded; replica-local password state is kept until a later one is.',
                ExceptionLogging::makeLogContext($e),
            );
        }
    }
}
