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

namespace Tests\Unit\FreeDSx\Ldap\Server\PasswordModify\Target;

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Write\Routing\ReservedContextWriteGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\ManagerEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SeededEntries;
use FreeDSx\Ldap\Server\NamingContext\NamingContextRegistry;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetAuthorizer;
use FreeDSx\Ldap\Server\PasswordModify\Target\TargetLookup;
use FreeDSx\Ldap\Server\PasswordPolicy\Guard\PasswordPolicyChangeGuard;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class TargetAuthorizerTest extends TestCase
{
    use ServerContainerTrait;

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private ReadBackendInterface&MockObject $backend;

    private BindNameResolverInterface&MockObject $names;

    private AccessControlInterface&MockObject $accessControl;

    private TargetAuthorizer $subject;

    protected function setUp(): void
    {
        $this->backend = $this->createMock(ReadBackendInterface::class);
        $this->names = $this->createMock(BindNameResolverInterface::class);
        $this->accessControl = $this->createMock(AccessControlInterface::class);
        $this->subject = $this->authorizerWith(SchemaResource::Core->load());
    }

    public function test_a_request_naming_no_one_targets_the_requesters_own_entry(): void
    {
        $this->backend
            ->method('get')
            ->willReturn(self::user());

        $target = $this->subject->authorize(
            new PasswordModifyRequest(
                null,
                null,
                'new-secret',
            ),
            BindToken::fromDn(self::USER_DN),
        );

        self::assertSame(
            [
                self::USER_DN,
                true,
            ],
            [
                $target->entry->getDn()->toString(),
                $target->isSelf,
            ],
        );
    }

    public function test_the_change_is_authorized_by_the_name_the_schema_gives_the_password(): void
    {
        $this->names
            ->method('resolve')
            ->willReturn(self::user());
        $this->accessControl
            ->expects(self::once())
            ->method('authorizeModify')
            ->with(
                self::anything(),
                self::anything(),
                ['password'],
            );
        $this->accessControl
            ->expects(self::once())
            ->method('authorizeAttribute')
            ->with(
                self::anything(),
                self::anything(),
                'password',
                AttributeAccess::Modify,
            );
        $renamed = (new Schema())->addAttributeType(new AttributeType(
            AttributeTypeOid::OID_USER_PASSWORD,
            [
                'password',
                'userPassword',
            ],
        ));

        $this->authorizerWith(SchemaResource::Core->load()->merge($renamed))->authorize(
            new PasswordModifyRequest(
                self::USER_DN,
                null,
                'new-secret',
            ),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
        );
    }

    public function test_the_change_is_authorized_as_a_modify_of_the_password(): void
    {
        $token = BindToken::fromDn('cn=admin,dc=foo,dc=bar');
        $isTheUser = self::callback(static fn(Dn $dn): bool => $dn->toString() === self::USER_DN);
        $this->names
            ->method('resolve')
            ->willReturn(self::user());
        $this->accessControl
            ->expects(self::once())
            ->method('authorizeModify')
            ->with(
                $token,
                $isTheUser,
                ['userPassword'],
            );
        $this->accessControl
            ->expects(self::once())
            ->method('authorizeAttribute')
            ->with(
                $token,
                $isTheUser,
                'userPassword',
                AttributeAccess::Modify,
            );

        $this->subject->authorize(
            new PasswordModifyRequest(
                self::USER_DN,
                null,
                'new-secret',
            ),
            $token,
        );
    }

    public function test_a_session_that_must_change_its_password_is_refused_before_any_authorization(): void
    {
        $this->names
            ->method('resolve')
            ->willReturn(self::user());
        $this->accessControl
            ->expects(self::never())
            ->method('authorizeModify');
        $token = BindToken::fromDn('cn=other,dc=foo,dc=bar');
        $token->markMustChangePassword();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->authorize(
            new PasswordModifyRequest(
                self::USER_DN,
                null,
                'new-secret',
            ),
            $token,
        );
    }

    public function test_a_missing_named_target_is_authorized_against_the_root_before_it_is_reported(): void
    {
        $this->names
            ->method('resolve')
            ->willReturn(null);
        $this->accessControl
            ->expects(self::once())
            ->method('authorizeModify')
            ->with(
                self::anything(),
                new Dn(''),
                ['userPassword'],
            );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::NO_SUCH_OBJECT);

        $this->subject->authorize(
            new PasswordModifyRequest(
                'cn=ghost,dc=foo,dc=bar',
                null,
                'new-secret',
            ),
            BindToken::fromDn('cn=admin,dc=foo,dc=bar'),
        );
    }

    public function test_an_entry_the_server_owns_but_does_not_seed_is_refused(): void
    {
        $this->names
            ->method('resolve')
            ->willReturn(new Entry(
                new Dn('cn=server,cn=config'),
                new Attribute(
                    'userPassword',
                    '12345',
                ),
            ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);
        $this->expectExceptionMessage('A server-owned naming context cannot be written to.');

        $this->subject->authorize(
            new PasswordModifyRequest(
                'cn=server,cn=config',
                null,
                'new-secret',
            ),
            ManagerToken::of(BindToken::fromDn(ConfigDn::Manager->value)),
        );
    }

    public function test_a_stored_schema_cannot_be_given_a_password(): void
    {
        $schema = SchemaSetFixture::entry('acme');
        $this->names
            ->method('resolve')
            ->willReturn($schema);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->authorize(
            new PasswordModifyRequest(
                $schema->getDn()->toString(),
                null,
                'new-secret',
            ),
            ManagerToken::of(BindToken::fromDn(ConfigDn::Manager->value)),
        );
    }

    private function authorizerWith(Schema $schema): TargetAuthorizer
    {
        return new TargetAuthorizer(
            new TargetLookup(
                $this->backend,
                $this->names,
            ),
            $this->accessControl,
            new ReservedContextWriteGuard(
                NamingContextRegistry::forServer(),
                new SeededEntries([new ManagerEntry()]),
            ),
            $this->fromConnectionScope(PasswordPolicyChangeGuard::class),
            new AttributeTypeSpelling($schema),
        );
    }

    private static function user(): Entry
    {
        return new Entry(
            new Dn(self::USER_DN),
            new Attribute(
                'userPassword',
                '12345',
            ),
        );
    }
}
