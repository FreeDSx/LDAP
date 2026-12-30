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

namespace Tests\Integration\FreeDSx\Ldap\Security\Concern;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\ManagedServerTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

/**
 * Logs in with a certificate, on a server whose entries and settings decide who that is.
 */
trait CertificateLoginTrait
{
    use ManagedServerTrait;

    abstract protected function certificateClient(
        TestCertificate $certificate = TestCertificate::User,
        bool $useSsl = true,
    ): LdapClient;

    protected function startCertificateServer(string ...$extraArgs): void
    {
        $this->startServer(
            '--external',
            '--tls=' . TlsMode::StartTls->value,
            '--log',
            ...$extraArgs,
        );
    }

    protected function requireFingerprints(bool $isRequired): void
    {
        $this->changeSetting(
            ConfigDn::Auth->value,
            'freeDSxAuthFingerprintRequired',
            $isRequired ? 'TRUE' : 'FALSE',
        );
    }

    protected function changeEntry(
        string $dn,
        Change ...$changes,
    ): void {
        $administrator = $this->openConnection('cn=admin,dc=foo,dc=bar');

        try {
            $administrator->sendAndReceive(Operations::modify(
                $dn,
                ...$changes,
            ));
        } finally {
            $administrator->unbind();
        }
    }

    protected function bindResultOf(TestCertificate $certificate): int
    {
        $client = $this->connectWith($certificate);

        try {
            return self::resultOf(fn() => $this->bindExternal($client));
        } finally {
            $client->close();
        }
    }

    protected function connectWith(TestCertificate $certificate): LdapClient
    {
        $client = $this->certificateClient(
            $certificate,
            useSsl: false,
        );
        $client->startTls();

        return $client;
    }

    protected function bindExternal(LdapClient $client): void
    {
        $client->bindSasl(
            new ExternalOptions(),
            MechanismName::EXTERNAL,
        );
    }
}
