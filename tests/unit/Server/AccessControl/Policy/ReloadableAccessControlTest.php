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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Policy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Server\AccessControl\BackendAwareInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadScopeInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\TestCase;

final class ReloadableAccessControlTest extends TestCase
{
    private const OID = '1.2.3.4';

    private ReloadableAccessControl $subject;

    protected function setUp(): void
    {
        $this->subject = new ReloadableAccessControl(new RuleBasedAccessControl(AclRules::fromEmpty(
            extendedOps: [ExtendedOperationRule::allow(Subject::anyone(), self::OID)],
        )));
    }

    public function test_decisions_come_from_the_installed_policy(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->authorizeExtendedOperation(
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            self::OID,
        );
    }

    public function test_decisions_after_a_replace_come_from_the_new_policy(): void
    {
        $this->subject->replace(new RuleBasedAccessControl(AclRules::fromEmpty()));

        $this->expectException(OperationException::class);

        $this->subject->authorizeExtendedOperation(
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            self::OID,
        );
    }

    public function test_a_modify_after_a_replace_is_decided_by_the_new_policy(): void
    {
        $this->subject->replace(new RuleBasedAccessControl(AclRules::fromEmpty(operations: [
            AttributeModifyRule::allow(
                Subject::anyone(),
                new AnyTargetMatcher(),
                'title',
            ),
        ])));

        $this->expectNotToPerformAssertions();

        $this->subject->authorizeModify(
            BindToken::fromDn('cn=user,dc=foo,dc=bar'),
            new Dn('cn=other,dc=foo,dc=bar'),
            ['title'],
        );
    }

    public function test_the_administrators_come_from_the_policy_installed_now(): void
    {
        $administrators = Subject::dn('cn=admin,dc=foo,dc=bar');

        $this->subject->replace(new RuleBasedAccessControl(
            AclRules::fromEmpty()->with(RulePresets::credentialProtection($administrators)),
        ));

        self::assertSame(
            [$administrators],
            $this->subject->administrators(),
        );
    }

    public function test_the_administrators_cannot_be_read_from_a_policy_that_is_not_rule_based(): void
    {
        $this->subject->replace($this->createMock(AccessControlInterface::class));

        $this->expectException(SubjectEvaluationException::class);

        $this->subject->administrators();
    }

    public function test_a_read_scope_stops_being_current_once_the_policy_is_replaced(): void
    {
        $scope = $this->subject->readScope(BindToken::fromDn('cn=user,dc=foo,dc=bar'));

        self::assertTrue($scope->isCurrent());

        $this->subject->replace(new RuleBasedAccessControl(AclRules::fromEmpty()));

        self::assertFalse($scope->isCurrent());
        self::assertTrue($this->subject->readScope(BindToken::fromDn('cn=user,dc=foo,dc=bar'))->isCurrent());
    }

    public function test_whether_a_read_scope_sees_every_entry_comes_from_the_installed_policy(): void
    {
        $scope = $this->createMock(ReadScopeInterface::class);
        $scope
            ->method('isEveryEntryVisible')
            ->willReturn(false);
        $policy = $this->createMock(AccessControlInterface::class);
        $policy
            ->method('readScope')
            ->willReturn($scope);
        $this->subject->replace($policy);

        self::assertFalse($this->subject->readScope(BindToken::fromDn('cn=user,dc=foo,dc=bar'))->isEveryEntryVisible());
    }

    public function test_a_replacing_policy_receives_the_backend_set_earlier(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $replacement = $this->createMockForIntersectionOfInterfaces([
            AccessControlInterface::class,
            BackendAwareInterface::class,
        ]);
        $replacement
            ->expects(self::once())
            ->method('setBackend')
            ->with($backend);

        $this->subject->setBackend($backend);
        $this->subject->replace($replacement);
    }

    public function test_the_backend_is_passed_to_the_installed_policy(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $installed = $this->createMockForIntersectionOfInterfaces([
            AccessControlInterface::class,
            BackendAwareInterface::class,
        ]);
        $installed
            ->expects(self::once())
            ->method('setBackend')
            ->with($backend);
        $subject = new ReloadableAccessControl($installed);

        $subject->setBackend($backend);
    }
}
