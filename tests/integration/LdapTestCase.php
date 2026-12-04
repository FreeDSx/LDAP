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

namespace Tests\Integration\FreeDSx\Ldap;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\LdapClient;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Throwable;

class LdapTestCase extends TestCase
{
    use RequiresExtensionsTrait;

    /**
     * @var LdapClient[]
     */
    private array $issuedClients = [];

    /**
     * Releases every socket handed out, so a later test that forks cannot inherit one a test forgot to close.
     */
    protected function tearDown(): void
    {
        foreach ($this->issuedClients as $client) {
            try {
                $client->disconnect();
            } catch (Throwable) {
                // The server may already be gone; only releasing the socket matters here.
            }
        }

        $this->issuedClients = [];

        parent::tearDown();
    }

    protected function getClient(ClientOptions $options): LdapClient
    {
        $client = new LdapClient($options);
        $this->issuedClients[] = $client;

        return $client;
    }
}
