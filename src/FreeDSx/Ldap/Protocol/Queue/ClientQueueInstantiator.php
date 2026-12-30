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

namespace FreeDSx\Ldap\Protocol\Queue;

use FreeDSx\Ldap\Protocol\Decoder\ResponseMessageDecoder;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\SocketPool;

/**
 * This class is purely used to lazy-load / instantiate the queue. As when the queue loads we need to provide a socket.
 * The socket for the queue is instantiated from a socket pool, which initiates a connection. We want to delay that
 * connection until the queue is actually required for usage.
 */
class ClientQueueInstantiator
{
    private ?ClientQueue $clientQueue = null;

    private bool $isClosedForGood = false;

    public function __construct(
        private readonly SocketPool $socketPool,
        private readonly ResponseMessageDecoder $messageDecoder,
    ) {}

    /**
     * @throws ConnectionException when the connection was closed for good before the queue was ever needed.
     */
    public function make(): ClientQueue
    {
        if ($this->clientQueue) {
            return $this->clientQueue;
        }
        if ($this->isClosedForGood()) {
            throw new ConnectionException('The connection was closed for good and is not reopened.');
        }
        $this->clientQueue = new ClientQueue(
            $this->socketPool,
            $this->messageDecoder,
        );
        // Another task may have closed it for good while it connected.
        if ($this->isClosedForGood()) {
            $this->clientQueue->closeForGood();
        }

        return $this->clientQueue;
    }

    /**
     * This allows us to check if the queue has been instantiated and connected, as for some operations we do not want
     * to bother we if we never connected in the first place.
     */
    public function isInstantiatedAndConnected(): bool
    {
        return $this->clientQueue !== null
            && $this->clientQueue->isConnected();
    }

    /**
     * Whether the queue exists and its connection has been upgraded.
     */
    public function isInstantiatedAndEncrypted(): bool
    {
        return $this->clientQueue !== null
            && $this->clientQueue->isConnected()
            && $this->clientQueue->isEncrypted();
    }

    /**
     * Close the connection socket if the queue was instantiated. It will reconnect on next use.
     */
    public function close(): void
    {
        $this->clientQueue?->close();
    }

    /**
     * Close the connection socket and refuse to open another, whether or not the queue was instantiated.
     */
    public function closeForGood(): void
    {
        $this->isClosedForGood = true;
        $this->clientQueue?->closeForGood();
    }

    /**
     * @phpstan-impure
     */
    private function isClosedForGood(): bool
    {
        return $this->isClosedForGood;
    }
}
