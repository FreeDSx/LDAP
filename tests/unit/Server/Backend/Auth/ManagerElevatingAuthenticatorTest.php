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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\ManagerElevatingAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ManagerElevatingAuthenticatorTest extends TestCase
{
    private const MANAGER_DN = 'cn=manager,cn=config';

    private PasswordAuthenticatableInterface&MockObject $custom;

    private PasswordAuthenticatableInterface&MockObject $stored;

    private ManagerElevatingAuthenticator $subject;

    protected function setUp(): void
    {
        $this->custom = $this->createMock(PasswordAuthenticatableInterface::class);
        $this->stored = $this->createMock(PasswordAuthenticatableInterface::class);
        $this->subject = new ManagerElevatingAuthenticator(
            $this->stored,
            $this->custom,
            new ManagerElevation(),
        );
    }

    public function test_a_bind_as_the_manager_is_checked_against_its_stored_entry_alone(): void
    {
        $this->custom
            ->expects(self::never())
            ->method('authenticate');
        $this->stored
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(self::MANAGER_DN));

        self::assertInstanceOf(
            ManagerToken::class,
            $this->subject->authenticate(
                self::MANAGER_DN,
                'secret',
            ),
        );
    }

    public function test_another_authenticator_naming_the_manager_is_refused(): void
    {
        $this->custom
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(self::MANAGER_DN));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->authenticate(
            'uid=someone',
            'secret',
        );
    }

    public function test_any_other_identity_is_left_to_the_configured_authenticator(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $this->custom
            ->method('authenticate')
            ->willReturn($token);

        self::assertSame(
            $token,
            $this->subject->authenticate(
                'cn=user,dc=foo,dc=bar',
                'secret',
            ),
        );
    }

    public function test_a_sasl_identity_for_the_manager_comes_from_its_stored_entry_alone(): void
    {
        $identity = new SaslIdentity(
            ['secret'],
            new Dn(self::MANAGER_DN),
        );
        $this->custom
            ->expects(self::never())
            ->method('getSaslIdentity');
        $this->stored
            ->method('getSaslIdentity')
            ->willReturn($identity);

        self::assertSame(
            $identity,
            $this->subject->getSaslIdentity(
                self::MANAGER_DN,
                MechanismName::PLAIN,
            ),
        );
    }

    public function test_a_sasl_identity_another_authenticator_gives_the_manager_is_refused(): void
    {
        $this->custom
            ->method('getSaslIdentity')
            ->willReturn(new SaslIdentity(
                ['secret'],
                new Dn(self::MANAGER_DN),
            ));

        self::assertNull($this->subject->getSaslIdentity(
            'someone',
            MechanismName::PLAIN,
        ));
    }

    public function test_with_no_other_authenticator_the_manager_spelled_any_way_is_elevated(): void
    {
        $stored = $this->createMock(PasswordAuthenticatableInterface::class);
        $stored
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(self::MANAGER_DN));

        self::assertInstanceOf(
            ManagerToken::class,
            (new ManagerElevatingAuthenticator(
                $stored,
                null,
                new ManagerElevation(),
            ))->authenticate(
                'commonName=manager,cn=config',
                'secret',
            ),
        );
    }
}
