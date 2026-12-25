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
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\TestWorker;
use Throwable;

use function strtolower;

final class LdapExternalSaslServerTest extends ServerTestCase
{
    use RawClientQueueTrait;

    /**
     * Client cert with subject "/DC=bar/DC=foo/CN=extuser" -> maps to the seeded cn=extuser,dc=foo,dc=bar.
     */
    private const CLIENT_CERT = __DIR__ . '/../../resources/cert/test-cases/ext-client.crt';

    private const CLIENT_KEY = __DIR__ . '/../../resources/cert/test-cases/ext-client.key';

    /**
     * Client cert whose subject maps to cn=nobody,dc=foo,dc=bar, which is not seeded.
     */
    private const NOBODY_CERT = __DIR__ . '/../../resources/cert/test-cases/ext-nobody.crt';

    private const NOBODY_KEY = __DIR__ . '/../../resources/cert/test-cases/ext-nobody.key';

    /**
     * Self-signed client cert with the same subject as the trusted one, which no CA the server trusts issued.
     */
    private const SELF_SIGNED_CERT = __DIR__ . '/../../resources/cert/test-cases/ext-self-signed.crt';

    private const SELF_SIGNED_KEY = __DIR__ . '/../../resources/cert/test-cases/ext-self-signed.key';

    /**
     * @var LdapClient[]
     */
    private array $certificateClients = [];

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--tls=ldaps',
                '--external',
            ],
        );
    }

    public function tearDown(): void
    {
        foreach ($this->certificateClients as $client) {
            try {
                $client->unbind();
            } catch (Throwable) {
                // The connection may already be closed; ignore unbind failures.
            }
        }
        $this->certificateClients = [];

        parent::tearDown();
    }

    public function testItBindsViaSaslExternalAsTheCertificateIdentity(): void
    {
        $client = $this->clientWithCertificate(
            self::CLIENT_CERT,
            self::CLIENT_KEY,
        );

        $response = $client
            ->bindSasl(new ExternalOptions(), MechanismName::EXTERNAL)
            ->getResponse();

        self::assertInstanceOf(
            BindResponse::class,
            $response,
        );
        self::assertSame(
            0,
            $response->getResultCode(),
        );
        self::assertSame(
            'dn:cn=extuser,dc=foo,dc=bar',
            strtolower((string) $client->whoami()),
        );
    }

    public function testTheRootDseAdvertisesTheExternalMechanism(): void
    {
        $client = $this->clientWithCertificate(
            self::CLIENT_CERT,
            self::CLIENT_KEY,
        );
        $client->bindSasl(new ExternalOptions(), MechanismName::EXTERNAL);

        $rootDse = $client->read(
            '',
            ['supportedSaslMechanisms'],
        );

        self::assertNotNull($rootDse);
        self::assertContains(
            'EXTERNAL',
            $rootDse->get('supportedSaslMechanisms')?->getValues() ?? [],
        );
    }

    public function testExternalStaysOffAfterARestartOnceTheManagerRemovesIt(): void
    {
        $args = [
            '--tls=ldaps',
            '--external',
            '--storage=sqlite',
            '--manager',
            '--log',
        ];
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            $args,
        );
        $allowed = $this->externalBindFailure();

        $manager = $this->clientWithCertificate(
            self::CLIENT_CERT,
            self::CLIENT_KEY,
        );
        $manager->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );
        $manager->sendAndReceive(Operations::modify(
            ConfigDn::Auth->value,
            Change::reset('freeDSxAuthSaslMechanism'),
        ));
        $this->waitForServerOutput('Server configuration reloaded');
        $removed = $this->externalBindFailure();

        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                ...$args,
                '--keep-db',
            ],
        );

        self::assertSame(
            [
                null,
                ResultCode::AUTH_METHOD_UNSUPPORTED,
                ResultCode::AUTH_METHOD_UNSUPPORTED,
            ],
            [
                $allowed,
                $removed,
                $this->externalBindFailure(),
            ],
        );
    }

    public function testAnUnmappedCertificateIsRejected(): void
    {
        $client = $this->clientWithCertificate(
            self::NOBODY_CERT,
            self::NOBODY_KEY,
        );

        $this->expectException(BindException::class);

        $client->bindSasl(new ExternalOptions(), MechanismName::EXTERNAL);
    }

    public function testASelfSignedCertificateNamingAnEntryIsRefused(): void
    {
        $client = $this->clientWithCertificate(
            self::SELF_SIGNED_CERT,
            self::SELF_SIGNED_KEY,
        );

        $this->expectException(ConnectionException::class);

        // Suppressed as a TLS 1.3 client only learns of the refusal on its next read, which warns.
        @$client->bindSasl(
            new ExternalOptions(),
            MechanismName::EXTERNAL,
        );
    }

    public function testAnExternalBindWithoutTlsIsRefusedAsInappropriateAuthentication(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--external'],
        );
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest('EXTERNAL'),
            ));
            $response = $queue->getMessage(1)->getResponse();

            self::assertInstanceOf(
                BindResponse::class,
                $response,
            );
            self::assertSame(
                ResultCode::INAPPROPRIATE_AUTHENTICATION,
                $response->getResultCode(),
            );
        } finally {
            $queue->close();
        }
    }

    private function externalBindFailure(): ?int
    {
        try {
            $this->clientWithCertificate(
                self::CLIENT_CERT,
                self::CLIENT_KEY,
            )->bindSasl(
                new ExternalOptions(),
                MechanismName::EXTERNAL,
            );

            return null;
        } catch (BindException $e) {
            return $e->getCode();
        }
    }

    private function clientWithCertificate(
        string $cert,
        string $key,
    ): LdapClient {
        $client = new LdapClient(
            (new ClientOptions())
                ->setServers(['127.0.0.1'])
                ->setPort(TestWorker::port())
                ->setTransport('tcp')
                ->setUseSsl(true)
                ->setSslValidateCert(false)
                ->setSslCert($cert)
                ->setSslCertKey($key),
        );
        $this->certificateClients[] = $client;

        return $client;
    }
}
