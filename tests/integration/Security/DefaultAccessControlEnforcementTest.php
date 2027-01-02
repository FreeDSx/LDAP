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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\BuiltInRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\PrivilegedBypassAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\ConfigIdentityAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\EntryAuthenticatorInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\Token\AuthenticatedTokenInterface;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

/**
 * Composes the real manager authenticator with the bypass-wrapped default ACL, as the server wires them.
 */
final class DefaultAccessControlEnforcementTest extends TestCase
{
    use ServerContainerTrait;

    private const MANAGER_DN = ConfigDn::Manager->value;

    private const PASSWORD = '12345';

    private const HASH = '{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const OTHER_DN = 'cn=other,dc=foo,dc=bar';

    private PasswordAuthenticatableInterface $authenticator;

    private AccessControlInterface $accessControl;

    protected function setUp(): void
    {
        $container = $this->containerFor(EntryFixture::inMemoryStorage(
            Entry::fromArray(
                'dc=foo,dc=bar',
                [
                    'objectClass' => ['domain'],
                    'dc' => ['foo'],
                ],
            ),
            Entry::fromArray(
                self::USER_DN,
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ['user'],
                    'sn' => ['User'],
                    'userPassword' => [self::HASH],
                ],
            ),
            Entry::fromArray(
                self::OTHER_DN,
                [
                    'objectClass' => ['inetOrgPerson'],
                    'cn' => ['other'],
                    'sn' => ['Other'],
                    'userPassword' => [self::HASH],
                ],
            ),
            Entry::fromArray(
                ConfigDn::Manager->value,
                [
                    'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxManager'],
                    'cn' => ['manager'],
                    'userPassword' => [self::HASH],
                ],
            ),
        ));

        $stored = $container
            ->forConnection(
                $this->createMock(Socket::class),
                new ConnectionContext(),
            )
            ->get(EntryAuthenticatorInterface::class);
        $this->authenticator = new ConfigIdentityAuthenticator(
            $stored,
            null,
            new ManagerElevation(),
            new NodeElevation(
                $container->get(NodeIdentities::class),
                $container->get(AttributeTypeSpelling::class),
                NodeFixture::admission(),
                $container->get(NodeBindMechanismRecorder::class),
            ),
        );
        $this->accessControl = new PrivilegedBypassAccessControl(
            new RuleBasedAccessControl(BuiltInRules::all($container->get(Schema::class))),
        );
    }

    public function test_manager_binds_to_a_privileged_token_that_bypasses_the_credential_acl(): void
    {
        $manager = $this->authenticator->authenticate(
            self::MANAGER_DN,
            self::PASSWORD,
        );
        self::assertInstanceOf(
            ManagerToken::class,
            $manager,
        );

        // The manager may write any user's userPassword despite the default credential restriction.
        $this->accessControl->authorizeAttribute(
            $manager,
            new Dn(self::OTHER_DN),
            'userPassword',
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_normal_user_is_bound_by_the_credential_acl(): void
    {
        $user = $this->authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );

        // Self may write its own password.
        $this->accessControl->authorizeAttribute(
            $user,
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Write,
        );

        // But not another user's.
        $this->expectException(OperationException::class);
        $this->accessControl->authorizeAttribute(
            $user,
            new Dn(self::OTHER_DN),
            'userPassword',
            AttributeAccess::Write,
        );
    }

    public function test_manager_read_keeps_userPassword_that_a_normal_user_loses(): void
    {
        $manager = $this->authenticator->authenticate(
            self::MANAGER_DN,
            self::PASSWORD,
        );
        $user = $this->normalUser();

        $entry = Entry::fromArray(
            self::OTHER_DN,
            [
                'cn' => ['other'],
                'userPassword' => [self::HASH],
            ],
        );

        self::assertNotNull(
            $this->accessControl->readScope($manager)->readable($entry)->get('userPassword'),
        );
        self::assertNull(
            $this->accessControl->readScope($user)->readable($entry)->get('userPassword'),
        );
    }

    public function test_userPassword_is_write_only_for_self(): void
    {
        $user = $this->normalUser();
        $ownDn = new Dn(self::USER_DN);
        $ownEntry = Entry::fromArray(
            self::USER_DN,
            [
                'cn' => ['user'],
                'userPassword' => [self::HASH],
            ],
        );

        // Self may write its own password.
        $this->accessControl->authorizeAttribute(
            $user,
            $ownDn,
            'userPassword',
            AttributeAccess::Write,
        );

        // But self cannot read it, on search or via Compare.
        self::assertNull(
            $this->accessControl->readScope($user)->readable($ownEntry)->get('userPassword'),
        );

        $this->expectException(OperationException::class);
        $this->accessControl->authorizeAttribute(
            $user,
            $ownDn,
            'userPassword',
            AttributeAccess::Read,
        );
    }

    private function normalUser(): AuthenticatedTokenInterface
    {
        return $this->authenticator->authenticate(
            self::USER_DN,
            self::PASSWORD,
        );
    }
}
