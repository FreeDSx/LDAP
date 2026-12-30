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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\ManagedServerTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\TlsMode;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

/**
 * Which certificates an entry is logged in to with, by the fingerprints it holds.
 */
abstract class CertificateFingerprintTestCase extends ServerTestCase
{
    use ManagedServerTrait;

    private const FINGERPRINT = 'freeDSxCertificateFingerprint';

    private const USER_DN = AuthOptionGroup::EXTERNAL_USER_DN;

    private const ADMINISTRATOR_DN = 'cn=admin,dc=foo,dc=bar';

    /**
     * The entry the subject of the other trusted certificate names.
     */
    private const RENAMED_DN = 'cn=nobody,dc=foo,dc=bar';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();
    }

    public function test_a_certificate_the_entry_no_longer_holds_logs_in_only_where_none_is_required(): void
    {
        $this->startCertificateServer();
        $enrolled = $this->bindResultOf(TestCertificate::User);

        $this->changeEntry(
            self::USER_DN,
            Change::reset(self::FINGERPRINT),
        );
        $removed = $this->bindResultOf(TestCertificate::User);
        $this->waitForServerOutput(ServerEvent::CertificateRefused->messageTemplate());
        $this->requireFingerprints(false);

        self::assertSame(
            [
                ResultCode::SUCCESS,
                ResultCode::INVALID_CREDENTIALS,
                ResultCode::SUCCESS,
            ],
            [
                $enrolled,
                $removed,
                $this->bindResultOf(TestCertificate::User),
            ],
        );
    }

    public function test_a_certificate_naming_the_new_dn_of_a_renamed_entry_logs_in_once_an_administrator_adds_it(): void
    {
        $this->startCertificateServer();
        $this->requireFingerprints(false);
        $this->asManager(static fn(LdapClient $manager) => $manager->rename(
            self::USER_DN,
            'cn=nobody',
        ));
        $renamed = $this->bindResultOf(TestCertificate::Nobody);

        $this->changeEntry(
            self::RENAMED_DN,
            Change::add(
                self::FINGERPRINT,
                TestCertificate::Nobody->fingerprint(),
            ),
        );

        self::assertSame(
            [ResultCode::INVALID_CREDENTIALS, ResultCode::SUCCESS],
            [$renamed, $this->bindResultOf(TestCertificate::Nobody)],
        );
    }

    public function test_a_user_cannot_add_a_certificate_to_its_own_entry(): void
    {
        $this->startCertificateServer();
        $client = $this->connectWith(TestCertificate::User);
        $this->bindExternal($client);

        self::assertSame(
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            self::resultOf(static fn() => $client->sendAndReceive(Operations::modify(
                self::USER_DN,
                Change::add(
                    self::FINGERPRINT,
                    TestCertificate::Nobody->fingerprint(),
                ),
            ))),
        );
    }

    public function test_a_refused_certificate_is_not_counted_as_a_wrong_password(): void
    {
        $this->startCertificateServer('--lockout-policy');
        $this->changeEntry(
            self::USER_DN,
            Change::replace(
                self::FINGERPRINT,
                TestCertificate::Nobody->fingerprint(),
            ),
        );
        $refused = $this->bindResultOf(TestCertificate::User);

        $failures = $this->asManager(static fn(LdapClient $manager) => $manager->read(
            self::USER_DN,
            ['pwdFailureTime'],
        )?->get('pwdFailureTime'));

        self::assertSame(
            [ResultCode::INVALID_CREDENTIALS, null],
            [$refused, $failures],
        );
    }

    private function startCertificateServer(string ...$extraArgs): void
    {
        $this->startServer(
            '--external',
            '--tls=' . TlsMode::StartTls->value,
            '--log',
            ...$extraArgs,
        );
    }

    private function requireFingerprints(bool $isRequired): void
    {
        $this->changeSetting(
            ConfigDn::Auth->value,
            'freeDSxAuthFingerprintRequired',
            $isRequired ? 'TRUE' : 'FALSE',
        );
    }

    private function changeEntry(
        string $dn,
        Change $change,
    ): void {
        $administrator = $this->openConnection(self::ADMINISTRATOR_DN);

        try {
            $administrator->sendAndReceive(Operations::modify(
                $dn,
                $change,
            ));
        } finally {
            $administrator->unbind();
        }
    }

    private function bindResultOf(TestCertificate $certificate): int
    {
        $client = $this->connectWith($certificate);

        try {
            return self::resultOf(fn() => $this->bindExternal($client));
        } finally {
            $client->close();
        }
    }

    private function connectWith(TestCertificate $certificate): LdapClient
    {
        $client = $this->certificateClient(
            $certificate,
            useSsl: false,
        );
        $client->startTls();

        return $client;
    }

    private function bindExternal(LdapClient $client): void
    {
        $client->bindSasl(
            new ExternalOptions(),
            MechanismName::EXTERNAL,
        );
    }
}
