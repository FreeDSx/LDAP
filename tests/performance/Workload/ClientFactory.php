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

namespace Tests\Performance\FreeDSx\Ldap\Workload;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use Tests\Performance\FreeDSx\Ldap\Config\ServerSettings;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;
use Throwable;

/**
 * Opens connections to the server under test, encrypted as the run asks and verified against the test certificate.
 */
final readonly class ClientFactory
{
    private const CONNECT_TIMEOUT = 5;

    private const READ_TIMEOUT = 30;

    public function __construct(
        private string $host,
        private int $port,
        private TlsMode $tls,
    ) {}

    public static function forServer(ServerSettings $server): self
    {
        return new self(
            $server->host,
            $server->port,
            $server->tls,
        );
    }

    /**
     * @throws ConnectionException when StartTLS cannot connect or negotiate
     * @throws OperationException when the server refuses StartTLS
     */
    public function make(): LdapClient
    {
        $client = new LdapClient($this->options());

        if ($this->tls !== TlsMode::StartTls) {
            return $client;
        }

        try {
            $client->startTls();
        } catch (Throwable $e) {
            $client->close();

            throw $e;
        }

        return $client;
    }

    private function options(): ClientOptions
    {
        $options = (new ClientOptions())
            ->setServers([$this->host])
            ->setPort($this->port)
            ->setTransport('tcp')
            ->setTimeoutConnect(self::CONNECT_TIMEOUT)
            ->setTimeoutRead(self::READ_TIMEOUT);

        if ($this->tls === TlsMode::None) {
            return $options;
        }

        return $options
            ->setUseSsl($this->tls === TlsMode::Ldaps)
            ->setSslValidateCert(true)
            ->setSslCaCert(TlsMode::SSL_CERT)
            ->setSslPeerName(TlsMode::SSL_PEER_NAME);
    }
}
