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
use FreeDSx\Ldap\Server\Backend\Auth\NodeRefusingAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Sasl\Mechanism\MechanismName;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class NodeRefusingAuthenticatorTest extends TestCase
{
    private const NODE_DN = 'cn=edge1,cn=nodes,cn=shared,cn=config';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private PasswordAuthenticatableInterface&MockObject $authenticator;

    private NodeRefusingAuthenticator $subject;

    protected function setUp(): void
    {
        $this->authenticator = $this->createMock(PasswordAuthenticatableInterface::class);
        $this->subject = new NodeRefusingAuthenticator($this->authenticator);
    }

    public function test_a_bind_authenticated_as_a_node_is_answered_as_a_wrong_password(): void
    {
        $this->authenticator
            ->method('authenticate')
            ->willReturn(BindToken::fromDn(self::NODE_DN));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->subject->authenticate(
            'uid=someone',
            'secret',
        );
    }

    public function test_a_bind_authenticated_as_anyone_else_is_left_alone(): void
    {
        $token = BindToken::fromDn(self::USER_DN);
        $this->authenticator
            ->method('authenticate')
            ->willReturn($token);

        self::assertSame(
            $token,
            $this->subject->authenticate(
                self::USER_DN,
                'secret',
            ),
        );
    }

    public function test_a_node_has_no_sasl_identity(): void
    {
        $this->authenticator
            ->method('getSaslIdentity')
            ->willReturn(new SaslIdentity(
                ['secret'],
                new Dn(self::NODE_DN),
            ));

        self::assertNull($this->subject->getSaslIdentity(
            'someone',
            MechanismName::PLAIN,
        ));
    }

    public function test_anyone_else_keeps_their_sasl_identity(): void
    {
        $identity = new SaslIdentity(
            ['secret'],
            new Dn(self::USER_DN),
        );
        $this->authenticator
            ->method('getSaslIdentity')
            ->willReturn($identity);

        self::assertSame(
            $identity,
            $this->subject->getSaslIdentity(
                'someone',
                MechanismName::PLAIN,
            ),
        );
    }
}
