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

use FreeDSx\Ldap\LdapClient;
use LogicException;

/**
 * A connection of its own kept open across ops until its owner closes it.
 */
final class HeldConnection
{
    private ?LdapClient $client = null;

    public function __construct(
        private readonly Connector $connector,
    ) {}

    public function open(): LdapClient
    {
        return $this->client ??= $this->connector->connect();
    }

    public function client(): LdapClient
    {
        if ($this->client === null) {
            throw new LogicException('A held connection is used only once opened.');
        }

        return $this->client;
    }

    public function close(): void
    {
        $client = $this->client;
        $this->client = null;

        if ($client !== null) {
            $this->connector->disconnect($client);
        }
    }
}
