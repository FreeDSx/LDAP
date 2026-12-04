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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\BackendAwareInterface;
use FreeDSx\Ldap\Server\AccessControl\ReservedContextAccessControl;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ReservedContextAccessControlTest extends TestCase
{
    private AccessControlInterface&MockObject $inner;

    private ReservedContextAccessControl $subject;

    protected function setUp(): void
    {
        $this->inner = $this->createMock(AccessControlInterface::class);
        $this->subject = new ReservedContextAccessControl(
            $this->inner,
            NamingContextRegistry::forServerDefaults(),
        );
    }

    public function test_an_operation_within_a_reserved_context_is_refused_without_reaching_the_inner_policy(): void
    {
        $this->inner
            ->expects(self::never())
            ->method('authorizeOperation');

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->authorizeOperation(
            OperationType::Search,
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            new Dn('cn=server,cn=config'),
        );
    }

    public function test_an_operation_outside_a_reserved_context_is_delegated(): void
    {
        $token = BindToken::fromDn('cn=user,dc=foo,dc=bar');
        $dn = new Dn('cn=user,dc=foo,dc=bar');

        $this->inner
            ->expects(self::once())
            ->method('authorizeOperation')
            ->with(
                OperationType::Search,
                $token,
                $dn,
            );

        $this->subject->authorizeOperation(
            OperationType::Search,
            $token,
            $dn,
        );
    }

    public function test_the_backend_is_forwarded_to_the_inner_policy(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $inner = $this->createMockForIntersectionOfInterfaces([
            AccessControlInterface::class,
            BackendAwareInterface::class,
        ]);
        $inner
            ->expects(self::once())
            ->method('setBackend')
            ->with($backend);

        $subject = new ReservedContextAccessControl(
            $inner,
            NamingContextRegistry::forServerDefaults(),
        );
        $subject->setBackend($backend);
    }
}
