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

namespace Tests\Integration\FreeDSx\Ldap\Security;

use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

use function strtolower;

/**
 * End-to-end SASL EXTERNAL proxied authorization: the cert identity cn=extuser is granted the control over dc=foo,dc=bar.
 */
final class LdapExternalSaslProxyServerTest extends ServerTestCase
{
    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--tls=ldaps',
                '--external',
                '--external-allow-proxy',
            ],
        );
    }

    public function testItProxiesToAnotherIdentityWhenGranted(): void
    {
        $client = $this->certificateClient();

        $client->bindSasl(
            (new ExternalOptions())->setAuthzId('dn:cn=user,dc=foo,dc=bar'),
            MechanismName::EXTERNAL,
        );

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            strtolower((string) $client->whoami()),
        );
    }

    public function testItBindsAsSelfWhenTheAuthzIdNamesTheCertificateIdentity(): void
    {
        $client = $this->certificateClient();

        $client->bindSasl(
            (new ExternalOptions())->setAuthzId('dn:cn=extuser,dc=foo,dc=bar'),
            MechanismName::EXTERNAL,
        );

        self::assertSame(
            'dn:cn=extuser,dc=foo,dc=bar',
            strtolower((string) $client->whoami()),
        );
    }

    public function testItDeniesProxyingToAnUnresolvableIdentity(): void
    {
        $client = $this->certificateClient();

        $this->expectException(BindException::class);

        $client->bindSasl(
            (new ExternalOptions())->setAuthzId('dn:cn=ghost,dc=foo,dc=bar'),
            MechanismName::EXTERNAL,
        );
    }
}
