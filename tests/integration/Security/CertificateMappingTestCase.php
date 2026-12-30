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
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use Tests\Integration\FreeDSx\Ldap\Security\Concern\CertificateLoginTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

use function array_map;

/**
 * Which entry a certificate logs in to when a name it holds is matched to an attribute.
 */
abstract class CertificateMappingTestCase extends ServerTestCase
{
    use CertificateLoginTrait;

    private const MAPPING = 'freeDSxAuthCertificateMapping';

    private const ALICE_DN = AuthOptionGroup::EXTERNAL_USER_DN;

    private const OTHER_DN = 'cn=user,dc=foo,dc=bar';

    private const ALICE_EMAIL = 'alice@example.com';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();
    }

    public function test_a_certificate_logs_in_to_the_entry_holding_its_email_once_that_is_stored(): void
    {
        $this->startCertificateServer();
        $this->enrollAlice();
        $before = $this->bindResultOf(TestCertificate::Named);
        $this->mapEmail();

        $client = $this->connectWith(TestCertificate::Named);
        $this->bindExternal($client);

        self::assertSame(
            [
                ResultCode::INVALID_CREDENTIALS,
                'dn:' . self::ALICE_DN,
            ],
            [
                $before,
                $client->whoami(),
            ],
        );
    }

    public function test_an_address_copied_into_another_entry_does_not_block_the_login(): void
    {
        $this->startCertificateServer();
        $this->enrollAlice();
        $this->changeEntry(
            self::OTHER_DN,
            Change::replace(
                'mail',
                self::ALICE_EMAIL,
            ),
        );
        $this->mapEmail();

        $client = $this->connectWith(TestCertificate::Named);
        $this->bindExternal($client);

        self::assertSame(
            'dn:' . self::ALICE_DN,
            $client->whoami(),
        );
    }

    public function test_an_address_given_to_another_entry_does_not_log_the_certificate_in_to_it(): void
    {
        $this->startCertificateServer();
        $this->changeEntry(
            self::OTHER_DN,
            Change::replace(
                'mail',
                self::ALICE_EMAIL,
            ),
        );
        $this->mapEmail();

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->bindResultOf(TestCertificate::Named),
        );
        $this->waitForServerOutput('no_fingerprint');
    }

    public function test_a_certificate_without_a_single_entry_is_refused_even_where_no_fingerprint_is_required(): void
    {
        $this->startCertificateServer();
        $this->requireFingerprints(false);
        $this->mapEmail();
        $unknown = $this->bindResultOf(TestCertificate::Named);
        $this->waitForServerOutput('no_match');

        foreach ([self::ALICE_DN, self::OTHER_DN] as $dn) {
            $this->changeEntry(
                $dn,
                Change::replace(
                    'mail',
                    self::ALICE_EMAIL,
                ),
            );
        }
        $ambiguous = $this->bindResultOf(TestCertificate::Named);
        $this->waitForServerOutput('several_matches');

        self::assertSame(
            [
                ResultCode::INVALID_CREDENTIALS,
                ResultCode::INVALID_CREDENTIALS,
            ],
            [
                $unknown,
                $ambiguous,
            ],
        );
    }

    public function test_an_address_that_reads_like_two_does_not_log_in_as_the_second(): void
    {
        $this->startCertificateServer();
        $this->requireFingerprints(false);
        $this->changeEntry(
            self::ALICE_DN,
            Change::replace(
                'mail',
                self::ALICE_EMAIL,
            ),
            Change::reset('freeDSxCertificateFingerprint'),
        );
        $this->mapEmail();

        self::assertSame(
            [
                ResultCode::SUCCESS,
                ResultCode::INVALID_CREDENTIALS,
            ],
            [
                $this->bindResultOf(TestCertificate::Named),
                $this->bindResultOf(TestCertificate::Forged),
            ],
        );
        $this->waitForServerOutput(ServerEvent::CertificateRefused->messageTemplate());
    }

    public function test_a_certificate_whose_name_cannot_be_read_is_refused_and_logged(): void
    {
        $this->startCertificateServer();
        $this->changeSetting(
            ConfigDn::Auth->value,
            self::MAPPING,
            'userPrincipalName=mail',
        );

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $this->bindResultOf(TestCertificate::Unreadable),
        );
        $this->waitForServerOutput('unreadable_name');
    }

    public function test_a_mapping_no_certificate_could_log_in_by_is_refused(): void
    {
        $this->startCertificateServer();

        $results = array_map(
            fn(string $mapping): int => $this->managerResult(Operations::modify(
                ConfigDn::Auth->value,
                Change::replace(
                    self::MAPPING,
                    $mapping,
                ),
            )),
            [
                'email=notDefined',
                'email=userPassword',
                'serialNumber=mail',
            ],
        );

        self::assertSame(
            [
                ResultCode::CONSTRAINT_VIOLATION,
                ResultCode::CONSTRAINT_VIOLATION,
                ResultCode::CONSTRAINT_VIOLATION,
            ],
            $results,
        );
    }

    private function enrollAlice(): void
    {
        $this->changeEntry(
            self::ALICE_DN,
            Change::replace(
                'mail',
                self::ALICE_EMAIL,
            ),
            Change::replace(
                'freeDSxCertificateFingerprint',
                TestCertificate::Named->fingerprint(),
            ),
        );
    }

    private function mapEmail(): void
    {
        $this->changeSetting(
            ConfigDn::Auth->value,
            self::MAPPING,
            'email=mail',
        );
    }
}
