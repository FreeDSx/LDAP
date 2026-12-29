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
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;
use Tests\Support\FreeDSx\Ldap\Server\FlagFile;
use Tests\Support\FreeDSx\Ldap\TestCertificate;
use Tests\Support\FreeDSx\Ldap\TestWorker;

use function array_values;
use function copy;
use function file_get_contents;
use function mkdir;
use function openssl_x509_parse;
use function rmdir;
use function unlink;

/**
 * Which clients a server lets in by the certificate they present, or by presenting none.
 */
abstract class ClientCertificatesTestCase extends ServerTestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const USER_PASSWORD = '12345';

    private const CERTIFICATE_USER = 'dn:cn=extuser,dc=foo,dc=bar';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();
    }

    /**
     * @return iterable<string, array{TlsMode}>
     */
    public static function tlsModeProvider(): iterable
    {
        yield 'LDAPS' => [TlsMode::Ldaps];
        yield 'StartTLS' => [TlsMode::StartTls];
    }

    #[DataProvider('tlsModeProvider')]
    public function test_a_client_without_an_optional_certificate_binds_with_a_password(TlsMode $tls): void
    {
        $this->startServer(
            $tls,
            '--client-certificates=optional',
        );
        $client = $this->connect($tls);

        $client->bind(
            self::USER_DN,
            self::USER_PASSWORD,
        );

        self::assertSame(
            'dn:' . self::USER_DN,
            $client->whoami(),
        );
    }

    #[DataProvider('tlsModeProvider')]
    public function test_a_client_without_an_optional_certificate_cannot_bind_with_external(TlsMode $tls): void
    {
        $this->startServer(
            $tls,
            '--client-certificates=optional',
        );
        $client = $this->connect($tls);

        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INAPPROPRIATE_AUTHENTICATION);

        $this->bindExternal($client);
    }

    #[DataProvider('tlsModeProvider')]
    public function test_a_client_with_an_optional_certificate_binds_with_external(TlsMode $tls): void
    {
        $this->startServer(
            $tls,
            '--client-certificates=optional',
        );
        $client = $this->connect(
            $tls,
            TestCertificate::User,
        );

        $this->bindExternal($client);

        self::assertSame(
            self::CERTIFICATE_USER,
            $client->whoami(),
        );
    }

    #[DataProvider('tlsModeProvider')]
    public function test_an_untrusted_certificate_is_refused_even_when_optional(TlsMode $tls): void
    {
        $this->startServer(
            $tls,
            '--client-certificates=optional',
        );

        $this->expectException(ConnectionException::class);

        $this->connect(
            $tls,
            TestCertificate::SelfSigned,
        )->whoami();
    }

    #[DataProvider('tlsModeProvider')]
    public function test_a_client_without_a_required_certificate_is_refused(TlsMode $tls): void
    {
        $this->startServer(
            $tls,
            '--client-certificates=required',
        );

        $this->expectException(ConnectionException::class);

        $this->connect($tls)->whoami();
    }

    public function test_a_certificate_trusted_only_by_the_ca_directory_of_php_is_refused(): void
    {
        $directory = $this->makeCaDirectory(TestCertificate::SelfSigned);

        try {
            $this->createServerProcess(
                'tcp',
                [
                    ...$this->serverArgs(),
                    '--external',
                    '--tls=ldaps',
                ],
                phpArgs: ['-dopenssl.capath=' . $directory],
            );

            $this->expectException(ConnectionException::class);

            $this->connect(
                TlsMode::Ldaps,
                TestCertificate::SelfSigned,
            )->whoami();
        } finally {
            $this->removeCaDirectory(
                $directory,
                TestCertificate::SelfSigned,
            );
        }
    }

    public function test_a_reload_that_stops_asking_for_certificates_is_refused(): void
    {
        $flagFile = FlagFile::create('without-client-certificates');

        try {
            $this->startServer(
                TlsMode::Ldaps,
                '--log',
                '--reload-flag-file=' . $flagFile->path,
            );
            $this->requestServerReload();
            $this->waitForServerOutput('Configuration reload failed.');
            $client = $this->connect(
                TlsMode::Ldaps,
                TestCertificate::User,
            );
            $this->bindExternal($client);

            self::assertSame(
                self::CERTIFICATE_USER,
                $client->whoami(),
            );
        } finally {
            $flagFile->remove();
        }
    }

    /**
     * @return list<string>
     */
    abstract protected function serverArgs(): array;

    private function startServer(
        TlsMode $tls,
        string ...$args,
    ): void {
        $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--external',
                '--tls=' . $tls->value,
                ...array_values($args),
            ],
        );
    }

    private function connect(
        TlsMode $tls,
        ?TestCertificate $certificate = null,
    ): LdapClient {
        $useSsl = $tls === TlsMode::Ldaps;
        $client = $certificate === null
            ? $this->buildClient(
                'tcp',
                $useSsl,
            )
            : $this->certificateClient(
                $certificate,
                $useSsl,
            );

        if (!$useSsl) {
            $client->startTls();
        }

        return $client;
    }

    private function bindExternal(LdapClient $client): void
    {
        $client->bindSasl(
            new ExternalOptions(),
            MechanismName::EXTERNAL,
        );
    }

    private function makeCaDirectory(TestCertificate $certificate): string
    {
        $directory = TestWorker::path('ca');
        mkdir($directory);
        copy(
            $certificate->path(),
            $this->pathInCaDirectory(
                $directory,
                $certificate,
            ),
        );

        return $directory;
    }

    private function removeCaDirectory(
        string $directory,
        TestCertificate $certificate,
    ): void {
        unlink($this->pathInCaDirectory(
            $directory,
            $certificate,
        ));
        rmdir($directory);
    }

    private function pathInCaDirectory(
        string $directory,
        TestCertificate $certificate,
    ): string {
        $parsed = openssl_x509_parse((string) file_get_contents($certificate->path()));
        $subjectHash = $parsed['hash'] ?? null;
        self::assertIsString($subjectHash);

        // OpenSSL only finds a certificate named by the hash of its subject.
        return $directory . '/' . $subjectHash . '.0';
    }
}
