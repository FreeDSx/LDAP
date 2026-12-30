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

namespace FreeDSx\Ldap\Sync\Consumer\Credential\Rotation;

use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Server\Config\Replication\UpstreamProtection;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\RotationFailedReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Sync\Consumer\Credential\Bind\RotatableBind;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonceStore;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use Throwable;

use function abs;

/**
 * Changes the replica's own password on its primary when the manager asked for it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class NodePasswordRotator
{
    /**
     * How long to wait on each answer from the primary, as a rotation holds up the task it runs in.
     */
    public const READ_TIMEOUT_SECONDS = 10;

    /**
     * Seconds between attempts, which also outlasts a used request still in the replica's own copy of its entry.
     */
    public const RETRY_SECONDS = 300;

    private ?int $attemptedAt = null;

    private ?LdapClient $client = null;

    private bool $isClosed = false;

    public function __construct(
        private readonly RotationRequest $request,
        private readonly ?RotatableBind $bind,
        private readonly UpstreamProtection $upstream,
        private readonly NodeNonceStore $nonces,
        private readonly PrimaryConnectionFactory $connections,
        private readonly ClockInterface $clock,
        private readonly EventLogger $events,
    ) {}

    /**
     * @return bool Whether a change was tried, which may have ended the replica's sessions even if it seemed to fail.
     */
    public function rotateIfRequested(): bool
    {
        $now = $this->clock
            ->now()
            ->getTimestamp();

        if ($this->isWaiting($now) || !$this->request->isOpen()) {
            return false;
        }
        $this->attemptedAt = $now;

        if ($this->bind === null) {
            $this->failed(RotationFailedReason::BindNotRotatable);

            return false;
        }
        if (!$this->upstream->isProtected()) {
            $this->failed(RotationFailedReason::UpstreamUnprotected);

            return false;
        }

        try {
            $this->rotate($this->bind);
        } catch (Throwable $e) {
            // A change broken off by the close is tried again after the next start.
            if ($this->isClosed) {
                return true;
            }

            $this->failed(
                RotationFailedReason::Error,
                $e,
            );
        }

        return true;
    }

    /**
     * Breaks off a change in progress and starts no other.
     */
    public function close(): void
    {
        $this->isClosed = true;
        $this->client?->close();
    }

    private function isWaiting(int $now): bool
    {
        return $this->attemptedAt !== null
            && abs($now - $this->attemptedAt) < self::RETRY_SECONDS;
    }

    /**
     * The new password is kept before it is sent, as the primary may take it and its answer still be lost.
     */
    private function rotate(RotatableBind $bind): void
    {
        $nonce = $this->nonces->pending();

        // Held before it connects, for a close to reach it while the primary keeps it waiting.
        $client = $this->connections->makeClient();
        $this->client = $client;

        try {
            // A close that came any earlier had no client to close.
            if ($this->isClosed) {
                return;
            }
            $this->change(
                $client,
                $bind,
                $nonce,
            );
        } finally {
            $this->client = null;
            $client->disconnect();
        }
    }

    private function change(
        LdapClient $client,
        RotatableBind $bind,
        string $nonce,
    ): void {
        $this->connections->connect($client);

        // Connecting promotes a pending password an earlier attempt already got accepted.
        if ($this->nonces->read()->current === $nonce) {
            return;
        }

        $client->sendAndReceive(new PasswordModifyRequest(newPassword: $bind->secretFrom($nonce)));

        if ($this->nonces->promote($nonce)) {
            $this->events->record(ServerEvent::ReplicaPasswordRotated);
        }
    }

    private function failed(
        RotationFailedReason $reason,
        ?Throwable $cause = null,
    ): void {
        $this->events->record(
            ServerEvent::ReplicaRotationFailed,
            [EventContext::REASON => $reason->value],
            cause: $cause,
        );
    }
}
