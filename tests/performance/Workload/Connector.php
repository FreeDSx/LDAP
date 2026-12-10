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
use FreeDSx\Ldap\LdapClient;
use Tests\Performance\FreeDSx\Ldap\Config;
use Throwable;

/**
 * Opens connections to the server under test, bound as the configured identity.
 */
final readonly class Connector
{
    public function __construct(
        private Config $config,
    ) {}

    public function connect(): LdapClient
    {
        $client = $this->buildClient();
        $this->bind($client);

        return $client;
    }

    public function bind(LdapClient $client): void
    {
        $client->bind(
            $this->config->directory->bindDn,
            $this->config->directory->bindPassword,
        );
    }

    /**
     * Unbinds and closes, ignoring a connection the server already dropped.
     */
    public function disconnect(LdapClient $client): void
    {
        try {
            $client->unbind();
        } catch (Throwable) {
        }
    }

    private function buildClient(): LdapClient
    {
        return new LdapClient(
            (new ClientOptions())
                ->setServers([$this->config->server->host])
                ->setPort($this->config->server->port)
                ->setTransport('tcp')
                ->setTimeoutConnect(5)
                ->setTimeoutRead(30),
        );
    }
}
