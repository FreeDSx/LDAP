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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\NoticeOfDisconnectException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\PlainOptions;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;

final class LdapSessionStandingTest extends ServerTestCase
{
    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const RENAMED_DN = 'cn=renamed-user,dc=foo,dc=bar';

    private const STAFF_DN = 'ou=staff,dc=foo,dc=bar';

    private const TEAM_DN = 'ou=team,dc=foo,dc=bar';

    private const MANAGER_DN = 'cn=manager,cn=config';

    private const PASSWORD = '12345';

    private const NEW_OWNER_PASSWORD = 'the-new-owners-password';

    private const LOCKING_FAILURES = 2;

    public function setUp(): void
    {
        $this->setServerMode('ldap-password-policy');

        parent::setUp();

        $this->createServerProcess('tcp');
    }

    public function testASessionWhoseAccountIsDisabledIsEndedWithANoticeOfDisconnection(): void
    {
        $session = $this->sessionAs(self::USER_DN);

        $this->asAdministrator()->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));

        $this->assertEndedWithInvalidCredentials($session);
    }

    public function testASessionCannotActAsANewEntryAddedAtItsDn(): void
    {
        $session = $this->sessionAs(self::USER_DN);
        $administrator = $this->asAdministrator();
        $administrator->delete(self::USER_DN);
        $administrator->create(Entry::fromArray(
            self::USER_DN,
            [
                'cn' => 'user',
                'sn' => 'New Owner',
                'objectClass' => 'inetOrgPerson',
                'userPassword' => self::NEW_OWNER_PASSWORD,
            ],
        ));

        try {
            $session->sendAndReceive(new PasswordModifyRequest(
                userIdentity: self::USER_DN,
                newPassword: 'a-takeover-password',
            ));
            self::fail('The session should have been ended before it could set the new entry\'s password.');
        } catch (NoticeOfDisconnectException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
        $this->sessionAs(
            self::USER_DN,
            self::NEW_OWNER_PASSWORD,
        );
    }

    public function testASaslSessionActingForAnotherIsEndedOnceTheAccountItAuthenticatedAsIsDisabled(): void
    {
        $session = $this->buildClient('tcp');
        $session->bindSasl(
            (new PlainOptions())
                ->setUsername('admin')
                ->setPassword(self::PASSWORD)
                ->setAuthzId('dn:' . self::USER_DN),
            MechanismName::PLAIN,
        );
        self::assertSame(
            'dn:' . self::USER_DN,
            $session->whoami(),
        );

        $this->asAdministrator()->sendAndReceive(Operations::modify(
            self::ADMIN_DN,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));

        $this->assertEndedWithInvalidCredentials($session);
    }

    public function testASaslBindActingAsADisabledAccountIsRefusedWithInvalidCredentials(): void
    {
        $this->asAdministrator()->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));

        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->buildClient('tcp')->bindSasl(
            (new PlainOptions())
                ->setUsername('admin')
                ->setPassword(self::PASSWORD)
                ->setAuthzId('dn:' . self::USER_DN),
            MechanismName::PLAIN,
        );
    }

    public function testASessionFollowsItsEntryWhenItIsMovedAndWhenItsParentIsRenamed(): void
    {
        $session = $this->sessionAs(self::USER_DN);
        $administrator = $this->asAdministrator();
        $administrator->create(Entry::fromArray(
            self::STAFF_DN,
            [
                'ou' => 'staff',
                'objectClass' => 'organizationalUnit',
            ],
        ));

        $administrator->sendAndReceive(Operations::move(
            self::USER_DN,
            self::STAFF_DN,
        ));

        self::assertSame(
            'dn:cn=user,' . self::STAFF_DN,
            $session->whoami(),
        );

        $administrator->sendAndReceive(Operations::rename(
            self::STAFF_DN,
            'ou=team',
        ));

        self::assertSame(
            'dn:cn=user,' . self::TEAM_DN,
            $session->whoami(),
        );
        $session->sendAndReceive(Operations::modify(
            'cn=user,' . self::TEAM_DN,
            Change::replace(
                'description',
                'written as self',
            ),
        ));
        $written = $administrator->read(
            'cn=user,' . self::TEAM_DN,
            ['description'],
        );
        self::assertSame(
            'written as self',
            $written?->get('description')?->firstValue(),
        );
    }

    public function testASessionRenamedAwayStaysWithItsEntryWhenANewEntryTakesTheOldDn(): void
    {
        $session = $this->sessionAs(self::USER_DN);
        $administrator = $this->asAdministrator();
        $administrator->sendAndReceive(Operations::rename(
            self::USER_DN,
            'cn=renamed-user',
        ));
        $administrator->create(Entry::fromArray(
            self::USER_DN,
            [
                'cn' => 'user',
                'sn' => 'New Owner',
                'objectClass' => 'inetOrgPerson',
                'userPassword' => self::NEW_OWNER_PASSWORD,
            ],
        ));

        self::assertSame(
            'dn:' . self::RENAMED_DN,
            $session->whoami(),
        );
        try {
            $session->sendAndReceive(Operations::modify(
                self::USER_DN,
                Change::replace(
                    'description',
                    'not my entry',
                ),
            ));
            self::fail('The new entry at the old DN should not be the session\'s own.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                $e->getCode(),
            );
        }
    }

    public function testAFailureLockoutLeavesAnOpenSessionWorking(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--max-failure=' . self::LOCKING_FAILURES],
        );
        $session = $this->sessionAs(self::USER_DN);

        $this->failBinds(self::LOCKING_FAILURES);

        self::assertSame(
            'dn:' . self::USER_DN,
            $session->whoami(),
        );
        $this->expectException(BindException::class);
        $this->sessionAs(self::USER_DN);
    }

    public function testAnAdministratorPasswordResetLeavesAnOpenSessionWorking(): void
    {
        $session = $this->sessionAs(self::USER_DN);

        $this->asAdministrator()->sendAndReceive(Operations::modify(
            self::USER_DN,
            Change::replace(
                'userPassword',
                self::NEW_OWNER_PASSWORD,
            ),
        ));

        self::assertSame(
            'dn:' . self::USER_DN,
            $session->whoami(),
        );
    }

    public function testAManagerSessionIsEndedOnceTheManagerIsDisabled(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--manager'],
        );
        $session = $this->sessionAs(
            self::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );

        $this->sessionAs(
            self::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        )->sendAndReceive(Operations::modify(
            self::MANAGER_DN,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));

        $this->assertEndedWithInvalidCredentials($session);
        $this->expectException(BindException::class);
        $this->sessionAs(
            self::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );
    }

    private function sessionAs(
        string $dn,
        string $password = self::PASSWORD,
    ): LdapClient {
        $client = $this->buildClient('tcp');
        $client->bind(
            $dn,
            $password,
        );

        return $client;
    }

    private function failBinds(int $times): void
    {
        for ($i = 0; $i < $times; $i++) {
            try {
                $this->sessionAs(
                    self::USER_DN,
                    'not-the-password',
                );
                self::fail('A bind with the wrong password should not succeed.');
            } catch (BindException) {
            }
        }
    }

    private function asAdministrator(): LdapClient
    {
        return $this->sessionAs(self::ADMIN_DN);
    }

    private function assertEndedWithInvalidCredentials(LdapClient $session): void
    {
        try {
            $session->whoami();
            self::fail('The session should have been ended with a notice of disconnection.');
        } catch (NoticeOfDisconnectException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
    }
}
