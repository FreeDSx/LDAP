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

namespace FreeDSx\Ldap\Sync\Consumer\Credential\Bind;

use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonces;
use FreeDSx\Ldap\Sync\Consumer\Credential\Nonce\NodeNonceStore;

/**
 * Binds the replica to its primary with whichever of its own passwords the primary holds.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PrimaryBinder
{
    /**
     * @param ?RotatableBind $rotatable Null when the configured bind is the only one the replica can send.
     */
    public function __construct(
        private ?BindRequest $configured,
        private ?RotatableBind $rotatable,
        private NodeNonceStore $nonces,
        private EventLogger $events,
    ) {}

    /**
     * @throws BindException when the primary refuses every password the replica has, or cannot be bound to at all.
     */
    public function bind(LdapClient $client): void
    {
        if ($this->rotatable !== null) {
            $this->bindRotatable(
                $client,
                $this->rotatable,
            );

            return;
        }

        if ($this->configured !== null) {
            // A copy, as a mechanism the client selects is written to the request it sends.
            $client->sendAndReceive(clone $this->configured);
        }
    }

    /**
     * @throws BindException
     */
    private function bindRotatable(
        LdapClient $client,
        RotatableBind $bind,
    ): void {
        $nonces = $this->nonces->read();

        try {
            $this->bindByAny(
                $client,
                $bind,
                $nonces,
            );

            return;
        } catch (BindException $e) {
            $latest = self::isRefused($e)
                ? $this->nonces->read()
                : $nonces;
        }

        // Another task may have changed the password between the read and the binds.
        if ($latest->equals($nonces)) {
            $this->fail($e);
        }

        try {
            $this->bindByAny(
                $client,
                $bind,
                $latest,
            );
        } catch (BindException $e) {
            $this->fail($e);
        }
    }

    /**
     * Tries the current password, then the pending one, then the configured one, which a manager may have reset it to.
     *
     * @throws BindException
     */
    private function bindByAny(
        LdapClient $client,
        RotatableBind $bind,
        NodeNonces $nonces,
    ): void {
        if ($nonces->current !== null && $this->isAccepted($client, $bind->derivedFrom($nonces->current))) {
            return;
        }
        if ($nonces->pending !== null && $this->isAccepted($client, $bind->derivedFrom($nonces->pending))) {
            if ($this->nonces->promote($nonces->pending)) {
                $this->events->record(ServerEvent::ReplicaPasswordRotated);
            }

            return;
        }

        $client->sendAndReceive($bind->configured());
    }

    /**
     * @throws BindException when the bind failed for any reason but its password.
     */
    private function isAccepted(
        LdapClient $client,
        BindRequest $bind,
    ): bool {
        try {
            $client->sendAndReceive($bind);

            return true;
        } catch (BindException $e) {
            if (!self::isRefused($e)) {
                throw $e;
            }

            return false;
        }
    }

    /**
     * @throws BindException
     */
    private function fail(BindException $e): never
    {
        if (self::isRefused($e)) {
            $this->events->record(
                ServerEvent::ReplicaCredentialsRefused,
                cause: $e,
            );
        }

        throw $e;
    }

    private static function isRefused(BindException $e): bool
    {
        return $e->isAnswered()
            && $e->getCode() === ResultCode::INVALID_CREDENTIALS;
    }
}
