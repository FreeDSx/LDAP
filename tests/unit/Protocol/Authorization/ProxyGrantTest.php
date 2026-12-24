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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Authorization;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Authorization\ProxyGrant;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ProxyGrantTest extends TestCase
{
    private const ACTOR_DN = 'cn=admin,dc=example,dc=com';

    private const TARGET_DN = 'cn=alice,dc=example,dc=com';

    private AccessControlInterface&MockObject $accessControl;

    private ProxyGrant $subject;

    protected function setUp(): void
    {
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->subject = new ProxyGrant(
            $this->accessControl,
            new ManagerElevation(),
        );
    }

    public function test_a_target_the_rules_do_not_cover_is_not_covered(): void
    {
        $this->accessControl
            ->method('authorizeControl')
            ->willThrowException(new OperationException(
                'Insufficient access rights.',
                ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
            ));

        self::assertFalse($this->subject->covers(
            BindToken::fromDn(self::ACTOR_DN),
            new Dn(self::TARGET_DN),
        ));
    }

    public function test_a_grant_still_holds_while_the_rules_allow_it(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->with(
                self::anything(),
                Control::OID_PROXY_AUTHORIZATION,
            )
            ->willReturn(true);

        self::assertTrue($this->subject->stillHolds(
            new Dn(self::ACTOR_DN),
            new Dn(self::TARGET_DN),
        ));
    }

    public function test_a_grant_no_longer_holds_once_the_identity_may_not_use_it(): void
    {
        $this->accessControl
            ->method('mayUseControl')
            ->willReturn(false);

        self::assertFalse($this->subject->stillHolds(
            new Dn(self::ACTOR_DN),
            new Dn(self::TARGET_DN),
        ));
    }

    public function test_the_grant_is_judged_for_the_dn_given(): void
    {
        $actor = null;
        $this->accessControl
            ->method('mayUseControl')
            ->willReturnCallback(static function (TokenInterface $token) use (&$actor): bool {
                $actor = $token;

                return true;
            });

        $this->subject->stillHolds(
            new Dn(self::ACTOR_DN),
            new Dn(self::TARGET_DN),
        );

        self::assertInstanceOf(
            BindToken::class,
            $actor,
        );
        self::assertSame(
            self::ACTOR_DN,
            $actor->getResolvedDn()->toString(),
        );
    }

    public function test_the_manager_is_judged_with_its_privileges(): void
    {
        $actor = null;
        $this->accessControl
            ->method('mayUseControl')
            ->willReturnCallback(static function (TokenInterface $token) use (&$actor): bool {
                $actor = $token;

                return true;
            });

        $this->subject->stillHolds(
            ConfigDn::Manager->dn(),
            new Dn(self::TARGET_DN),
        );

        self::assertInstanceOf(
            ManagerToken::class,
            $actor,
        );
    }
}
