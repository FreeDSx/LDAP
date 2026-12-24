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

use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\PlainOptions;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;

/**
 * Binds as the manager stored in cn=manager,cn=config, the only identity that bypasses access control.
 */
abstract class ManagerTestCase extends ServerTestCase
{
    private const PASSWORD_SECTION_DN = ConfigDn::Password->value;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const USER_PASSWORD = '12345';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                ...$this->serverArgs(),
                '--sasl',
                '--manager',
                '--allow-proxy-to-manager',
                // A default policy locking after two failures, which the manager's own policy has to override.
                '--lockout-policy',
            ],
        );
    }

    public function test_a_simple_bind_as_the_manager_may_read_the_configuration_tree(): void
    {
        $this->ldapClient()->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );

        self::assertNotNull($this->ldapClient()->read(self::PASSWORD_SECTION_DN));
    }

    public function test_a_sasl_plain_bind_as_the_manager_may_read_the_configuration_tree(): void
    {
        $this->ldapClient()->bindSasl(
            (new PlainOptions())
                ->setUsername(AuthOptionGroup::MANAGER_DN)
                ->setPassword(AuthOptionGroup::MANAGER_PASSWORD),
            MechanismName::PLAIN,
        );

        self::assertNotNull($this->ldapClient()->read(self::PASSWORD_SECTION_DN));
    }

    public function test_the_manager_binds_with_a_password_it_gave_itself(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            AuthOptionGroup::MANAGER_DN,
            Change::replace(
                'userPassword',
                'a-new-manager-secret',
            ),
        )));

        $this->ldapClient()->bind(
            AuthOptionGroup::MANAGER_DN,
            'a-new-manager-secret',
        );

        self::assertNotNull($this->ldapClient()->read(self::PASSWORD_SECTION_DN));
    }

    public function test_wrong_passwords_never_lock_the_manager_out(): void
    {
        for ($attempt = 0; $attempt < 2; $attempt++) {
            try {
                $this->buildClient('tcp')->bind(
                    AuthOptionGroup::MANAGER_DN,
                    'not-the-manager-password',
                );
            } catch (BindException) {
            }
        }

        $this->ldapClient()->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );

        self::assertNotNull($this->ldapClient()->read(self::PASSWORD_SECTION_DN));
    }

    public function test_the_manager_cannot_assign_itself_another_policy(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            AuthOptionGroup::MANAGER_DN,
            Change::replace(
                'freeDSxPasswordPolicy',
                self::USER_DN,
            ),
        )));
    }

    public function test_a_lockout_the_manager_turns_on_in_its_own_policy_applies_to_it(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::ManagerPolicy->value,
            Change::replace(
                'pwdLockout',
                'TRUE',
            ),
            Change::replace(
                'pwdMaxFailure',
                '2',
            ),
            Change::replace(
                'pwdMinDelay',
                '0',
            ),
            Change::replace(
                'pwdMaxDelay',
                '0',
            ),
        )));

        for ($attempt = 0; $attempt < 3; $attempt++) {
            try {
                $this->buildClient('tcp')->bind(
                    AuthOptionGroup::MANAGER_DN,
                    'not-the-manager-password',
                );
            } catch (BindException) {
            }
        }

        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->ldapClient()->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );
    }

    public function test_acting_as_the_manager_through_the_proxied_authorization_control_is_refused(): void
    {
        $this->ldapClient()->bind(
            self::USER_DN,
            self::USER_PASSWORD,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->ldapClient()->sendAndReceive(
            Operations::whoami(),
            Controls::proxyAuthorization(AuthzId::fromString('dn:' . AuthOptionGroup::MANAGER_DN)),
        );
    }

    public function test_acting_as_the_manager_through_a_sasl_authorization_identity_is_refused(): void
    {
        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->ldapClient()->bindSasl(
            (new PlainOptions())
                ->setUsername(self::USER_DN)
                ->setPassword(self::USER_PASSWORD)
                ->setAuthzId('dn:' . AuthOptionGroup::MANAGER_DN),
            MechanismName::PLAIN,
        );
    }

    /**
     * The runner the server is started with.
     *
     * @return list<string>
     */
    abstract protected function serverArgs(): array;
}
