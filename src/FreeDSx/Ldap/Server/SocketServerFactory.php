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

namespace FreeDSx\Ldap\Server;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\ClientCertificates;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\StartRefusedReason;
use FreeDSx\Ldap\Server\ServerRunner\Runtime\Socket\SocketRuntimeInterface;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\SocketServer;
use FreeDSx\Socket\SocketServerOptions;
use FreeDSx\Socket\Transport;

readonly class SocketServerFactory
{
    public function __construct(
        private NetworkConfig $network,
        private SocketRuntimeInterface $runtime,
        private EventLogger $eventLogger = new EventLogger(null),
    ) {}

    /**
     * Whether each connection negotiates TLS itself, keeping slow handshakes out of the accept loop and sessions unshared.
     */
    public function isTlsHandshakeDeferred(): bool
    {
        return $this->network->isUseSsl()
            && Transport::from($this->network->getTransport()) === Transport::Tcp;
    }

    public function makeAndBind(): SocketServer
    {
        $isUnixSocket = $this->network->isUnixSocket();
        $resource = $isUnixSocket
            ? $this->network->getUnixSocket()
            : $this->network->getIp();

        if ($isUnixSocket) {
            $this->removeExistingSocketIfNeeded($resource);
        }

        return $this->bind(
            $resource,
            $isUnixSocket
                ? null
                : $this->network->getPort(),
            $this->serverOptions(),
        );
    }

    /**
     * Opens the listener that another process has bound and shared with this one.
     *
     * @throws ConnectionException
     */
    public function openShared(string $id): SocketServer
    {
        return SocketServer::fromShared(
            $id,
            $this->serverOptions(),
        );
    }

    protected function bind(
        string $resource,
        ?int $port,
        SocketServerOptions $options,
    ): SocketServer {
        return SocketServer::bind(
            $resource,
            $port,
            $options,
        );
    }

    private function serverOptions(): SocketServerOptions
    {
        $clientCertificates = $this->network->getClientCertificates();

        return (new SocketServerOptions())
            ->setTransport(Transport::from($this->network->getTransport()))
            ->setIdleTimeout($this->network->getIdleTimeout())
            ->setWriteTimeout($this->network->getWriteTimeout())
            ->setIo($this->runtime->io())
            ->setUseSsl($this->network->isUseSsl() && !$this->isTlsHandshakeDeferred())
            ->setSslCert($this->network->getSslCert())
            ->setSslCertKey($this->network->getSslCertKey())
            ->setSslCertPassphrase($this->network->getSslCertPassphrase())
            ->setSslCryptoMethod($this->network->getMinTlsVersion()->toServerCryptoMethod())
            ->setSslCiphers($this->network->getSslCiphers())
            ->setSslValidateCert($clientCertificates->areVerified())
            ->setSslRequirePeerCert($clientCertificates === ClientCertificates::Required)
            ->setSslCapturePeerCert(true)
            ->setSslCaCert($this->network->getSslCaCert())
            // Otherwise the certificates in PHP's own CA directory are trusted too.
            ->setSslCaPath('')
            ->setTimeoutHandshake($this->network->getSslHandshakeTimeout())
            ->setBacklog($this->runtime->backlog())
            ->setTcpNoDelay(!$this->network->isUnixSocket());
    }

    private function removeExistingSocketIfNeeded(string $socket): void
    {
        if (!file_exists($socket)) {
            return;
        }

        if (!is_writeable($socket)) {
            $this->refuseExistingSocket(
                $socket,
                StartRefusedReason::SocketNotWriteable,
                sprintf(
                    'The socket "%s" already exists and is not writeable. To run the LDAP server, you must remove the existing socket.',
                    $socket,
                ),
            );
        }

        if (!unlink($socket)) {
            $this->refuseExistingSocket(
                $socket,
                StartRefusedReason::SocketNotRemovable,
                sprintf(
                    'The existing socket "%s" could not be removed. To run the LDAP server, you must remove the existing socket.',
                    $socket,
                ),
            );
        }
    }

    private function refuseExistingSocket(
        string $socket,
        StartRefusedReason $reason,
        string $message,
    ): never {
        $refusal = new RuntimeException($message);
        $this->eventLogger->record(
            ServerEvent::StartRefused,
            [
                'socket' => $socket,
                EventContext::REASON => $reason->value,
            ],
            cause: $refusal,
        );

        throw $refusal;
    }
}
