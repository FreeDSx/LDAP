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
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\BackendAwareInterface;
use FreeDSx\Ldap\Server\AccessControl\Read\ReadScopeInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicySourceInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\GeneratedEntry;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\TestCase;

final class ReloadableAccessControlTest extends TestCase
{
    private const OID = '1.2.3.4';

    private ReloadableAccessControl $subject;

    protected function setUp(): void
    {
        $this->subject = new ReloadableAccessControl(self::allowing());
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

    public function test_the_rule_behind_a_right_comes_from_the_policy_installed_now(): void
    {
        $this->subject->replace(new RuleBasedAccessControl(AclRules::fromEmpty()->append(
            FilterAccessRule::deny(
                Subject::anyone(),
                'mail',
            )->named('no mail'),
        )));

        self::assertSame(
            'no mail',
            $this->subject->ruleBehind(
                EntrylessRight::Filter,
                BindToken::fromDn('cn=user,dc=foo,dc=bar'),
                'mail',
            ),
        );
    }

    public function test_the_administrators_come_from_the_policy_installed_now(): void
    {
        $administrators = Subject::dn('cn=admin,dc=foo,dc=bar');

        $this->subject->replace(new RuleBasedAccessControl(
            AclRules::fromEmpty()->replaceAdministrators($administrators),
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

    public function test_a_followed_policy_is_read_by_the_next_decision_and_kept_for_the_ones_after_it(): void
    {
        $source = $this->createMock(AccessPolicySourceInterface::class);
        $source
            ->expects(self::once())
            ->method('policy')
            ->willReturn(new RuleBasedAccessControl(AclRules::fromEmpty()));

        $this->subject->follow($source);

        self::assertSame(
            [ResultCode::INSUFFICIENT_ACCESS_RIGHTS, ResultCode::INSUFFICIENT_ACCESS_RIGHTS],
            [$this->decide(), $this->decide()],
        );
    }

    public function test_following_reads_nothing_before_a_decision_needs_it(): void
    {
        $source = $this->createMock(AccessPolicySourceInterface::class);
        $source
            ->expects(self::never())
            ->method('policy');

        $this->subject->follow($source);
    }

    public function test_a_followed_policy_that_cannot_be_read_refuses_until_it_can(): void
    {
        $source = $this->createStub(AccessPolicySourceInterface::class);
        $source
            ->method('policy')
            ->willReturnOnConsecutiveCalls(
                self::throwException(new OperationException(
                    'unread',
                    ResultCode::UNAVAILABLE,
                )),
                self::allowing(),
            );
        $this->subject->follow($source);

        self::assertSame(
            [ResultCode::UNAVAILABLE, ResultCode::SUCCESS],
            [$this->decide(), $this->decide()],
        );
    }

    public function test_the_policy_in_force_is_kept_while_its_source_has_none_to_give(): void
    {
        $source = $this->createMock(AccessPolicySourceInterface::class);
        $source
            ->expects(self::once())
            ->method('policy')
            ->willReturn(null);
        $before = $this->decide();
        $this->subject->follow($source);

        self::assertSame(
            [$before, $before],
            [$this->decide(), $this->decide()],
        );
    }

    public function test_a_policy_installed_while_an_older_one_is_read_is_kept(): void
    {
        $source = $this->createStub(AccessPolicySourceInterface::class);
        $source
            ->method('policy')
            ->willReturnCallback(function (): AccessControlInterface {
                $this->subject->replace(new RuleBasedAccessControl(AclRules::fromEmpty()));

                return self::allowing();
            });
        $this->subject->follow($source);

        self::assertSame(
            [ResultCode::INSUFFICIENT_ACCESS_RIGHTS, ResultCode::INSUFFICIENT_ACCESS_RIGHTS],
            [$this->decide(), $this->decide()],
        );
    }

    public function test_a_reread_policy_comes_from_the_source_of_the_one_in_force(): void
    {
        $source = $this->createStub(AccessPolicySourceInterface::class);
        $source
            ->method('policy')
            ->willReturn(new RuleBasedAccessControl(AclRules::fromEmpty()));
        $this->subject->replace(
            self::allowing(),
            new AccessSettings(),
            $source,
        );
        $before = $this->decide();
        $this->subject->reread();

        self::assertSame(
            [ResultCode::SUCCESS, ResultCode::INSUFFICIENT_ACCESS_RIGHTS],
            [$before, $this->decide()],
        );
    }

    public function test_a_reread_without_a_source_keeps_the_policy(): void
    {
        $generation = $this->subject->generation();

        $this->subject->reread();

        self::assertSame(
            [$generation, 0, ResultCode::SUCCESS],
            [
                $this->subject->generation(),
                $this->subject->settingsRevision(),
                $this->decide(),
            ],
        );
    }

    public function test_the_settings_revision_changes_with_a_reread_and_with_the_policy_installed_after_it(): void
    {
        $settings = new AccessSettings(['cn=admin,dc=foo,dc=bar']);
        $subject = new ReloadableAccessControl(
            self::allowing(),
            $settings,
            $this->createStub(AccessPolicySourceInterface::class),
        );
        $revisions = [];
        $subject->reread();
        $revisions[] = $subject->settingsRevision();
        $subject->replace(
            self::allowing(),
            $settings,
        );
        $revisions[] = $subject->settingsRevision();

        self::assertSame(
            [1, 2],
            $revisions,
        );
    }

    public function test_a_change_that_arrives_while_the_policy_is_read_is_read_too(): void
    {
        $source = $this->createStub(AccessPolicySourceInterface::class);
        $reads = 0;
        $source
            ->method('policy')
            ->willReturnCallback(function () use ($source, &$reads): AccessControlInterface {
                if (++$reads > 1) {
                    return new RuleBasedAccessControl(AclRules::fromEmpty());
                }
                $this->subject->follow($source);

                return self::allowing();
            });
        $this->subject->follow($source);

        self::assertSame(
            [ResultCode::INSUFFICIENT_ACCESS_RIGHTS, ResultCode::INSUFFICIENT_ACCESS_RIGHTS],
            [$this->decide(), $this->decide()],
        );
    }

    public function test_a_read_scope_stops_being_current_once_a_policy_is_followed(): void
    {
        $scope = $this->subject->readScope(BindToken::fromDn('cn=user,dc=foo,dc=bar'));

        $this->subject->follow($this->createStub(AccessPolicySourceInterface::class));

        self::assertFalse($scope->isCurrent());
    }

    public function test_the_settings_revision_changes_only_with_the_settings_a_policy_was_built_from(): void
    {
        $revisions = [];

        foreach ([[], ['cn=admin,dc=foo,dc=bar'], ['cn=admin,dc=foo,dc=bar'], []] as $administrators) {
            $this->subject->replace(
                self::allowing(),
                new AccessSettings($administrators),
            );
            $revisions[] = $this->subject->settingsRevision();
        }

        self::assertSame(
            [0, 1, 1, 2],
            $revisions,
        );
    }

    public function test_the_settings_revision_changes_between_node_ids_that_read_as_the_same_number(): void
    {
        $revisions = [];

        foreach (['10', '1e1', '1e1'] as $nodeId) {
            $this->subject->replace(
                self::allowing(),
                new AccessSettings(
                    [],
                    [],
                    new AccessRule(
                        'a rule',
                        10,
                        Effect::Deny,
                        [AccessSubject::node($nodeId)],
                        new AccessScope(
                            [AccessRight::Search],
                            [AccessTarget::everyEntry()],
                        ),
                    ),
                ),
            );
            $revisions[] = $this->subject->settingsRevision();
        }

        self::assertSame(
            [1, 2, 2],
            $revisions,
        );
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

    public function test_a_refusal_answers_unavailable_until_a_policy_is_installed(): void
    {
        $this->subject->refuse(self::allowing());
        $refused = $this->decide();
        $this->subject->replace(self::allowing());

        self::assertSame(
            [ResultCode::UNAVAILABLE, ResultCode::SUCCESS],
            [$refused, $this->decide()],
        );
    }

    public function test_a_refusal_still_decides_for_the_entries_the_server_generates(): void
    {
        $this->subject->refuse(new RuleBasedAccessControl(AclRules::fromEmpty(operations: [
            OperationRule::allow(
                Subject::anyone(),
                new AnyTargetMatcher(),
                OperationType::Search,
            ),
        ])));

        self::assertSame(
            [ResultCode::SUCCESS, ResultCode::UNAVAILABLE],
            [
                $this->decideSearch(GeneratedEntry::Monitor->value),
                $this->decideSearch('cn=user,dc=foo,dc=bar'),
            ],
        );
    }

    public function test_a_refusal_ends_a_search_already_under_way(): void
    {
        $scope = $this->subject->readScope(BindToken::fromDn('cn=user,dc=foo,dc=bar'));
        $this->subject->refuse(self::allowing());

        $this->expectExceptionCode(ResultCode::UNAVAILABLE);

        $scope->isEntryVisible(Entry::create('cn=other,dc=foo,dc=bar'));
    }

    public function test_the_settings_revision_changes_with_a_refusal(): void
    {
        $before = $this->subject->settingsRevision();

        $this->subject->refuse(self::allowing());

        self::assertSame(
            $before + 1,
            $this->subject->settingsRevision(),
        );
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

    private static function allowing(): RuleBasedAccessControl
    {
        return new RuleBasedAccessControl(AclRules::fromEmpty(
            extendedOps: [
                ExtendedOperationRule::allow(
                    Subject::anyone(),
                    self::OID,
                ),
            ],
        ));
    }

    private function decideSearch(string $dn): int
    {
        try {
            $this->subject->authorizeOperation(
                OperationType::Search,
                BindToken::fromDn('cn=user,dc=foo,dc=bar'),
                new Dn($dn),
            );
        } catch (OperationException $e) {
            return $e->getCode();
        }

        return ResultCode::SUCCESS;
    }

    private function decide(): int
    {
        try {
            $this->subject->authorizeExtendedOperation(
                BindToken::fromDn('cn=user,dc=foo,dc=bar'),
                self::OID,
            );
        } catch (OperationException $e) {
            return $e->getCode();
        }

        return ResultCode::SUCCESS;
    }
}
