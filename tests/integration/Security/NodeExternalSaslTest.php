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

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * A client certificate an operator mapped to the provider's own registration, which is no identity to bind as.
 */
final class NodeExternalSaslTest extends ServerTestCase
{
    private const CLIENT_CERT = __DIR__ . '/../../resources/cert/test-cases/ext-client.crt';

    private const CLIENT_KEY = __DIR__ . '/../../resources/cert/test-cases/ext-client.key';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--tls=ldaps',
                '--external',
                '--external-identity=cn=' . SyncOptionGroup::PROVIDER_ID . ',' . ConfigDn::Nodes->value,
            ],
        );
    }

    public function test_an_external_bind_with_a_certificate_mapped_to_a_node_is_refused(): void
    {
        $client = new LdapClient(
            (new ClientOptions())
                ->setServers(['127.0.0.1'])
                ->setPort(TestWorker::port())
                ->setTransport('tcp')
                ->setUseSsl(true)
                ->setSslValidateCert(false)
                ->setSslCert(self::CLIENT_CERT)
                ->setSslCertKey(self::CLIENT_KEY),
        );

        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $client->bindSasl(
            new ExternalOptions(),
            MechanismName::EXTERNAL,
        );
    }
}
