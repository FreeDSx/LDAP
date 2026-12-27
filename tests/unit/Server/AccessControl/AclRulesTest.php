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

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\Policy\AclRuleNames;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\Generated\ServerMonitorHandler;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Preset\AclPresetInterface;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\ReplicaNodeSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class AclRulesTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private const OTHER_DN = 'cn=other,dc=foo,dc=bar';

    private const ADMIN_DN = 'cn=admin,dc=foo,dc=bar';

    private const HELPDESK_DN = 'cn=helpdesk,dc=foo,dc=bar';

    private RuleBasedAccessControl $subject;

    protected function setUp(): void
    {
        $this->subject = new RuleBasedAccessControl(
            self::defaultRules(),
        );
    }

    public function test_default_lets_self_write_its_own_userPassword(): void
    {
        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_replicaGrants_allows_the_sync_control_and_forward_op(): void
    {
        $rules = AclRules::fromEmpty()->with(RulePresets::replicaGrants(Subject::dn('cn=replica,dc=foo,dc=bar')));

        $control = $rules->getControlRules()[0];
        self::assertSame(
            Effect::Allow,
            $control->getEffect(),
        );
        self::assertContains(
            Control::OID_SYNC_REQUEST,
            $control->getControlOids(),
        );

        $extendedOp = $rules->getExtendedOperationRules()[0];
        self::assertSame(
            Effect::Allow,
            $extendedOp->getEffect(),
        );
        self::assertContains(
            ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
            $extendedOp->getExtendedOperationOids(),
        );
    }

    public function test_replicaGrants_defaults_to_the_registered_read_only_nodes(): void
    {
        self::assertInstanceOf(
            ReplicaNodeSubjectMatcher::class,
            AclRules::fromEmpty()->with(RulePresets::replicaGrants())->getControlRules()[0]->getSubject(),
        );
    }

    #[DataProvider('replicaReadyRulesProvider')]
    public function test_a_registered_replica_may_search_sync_and_forward_a_lock(AclRules $rules): void
    {
        $accessControl = new RuleBasedAccessControl($rules);
        $replica = NodeFixture::token(NodeFixture::entry());

        $accessControl->authorizeOperation(
            OperationType::Search,
            $replica,
            new Dn(self::USER_DN),
        );
        $accessControl->authorizeControl(
            $replica,
            new Dn('dc=foo,dc=bar'),
            Control::OID_SYNC_REQUEST,
        );
        $accessControl->authorizeExtendedOperation(
            $replica,
            ExtendedRequest::OID_PPOLICY_STATE_FORWARD,
        );
        $accessControl->authorizeAttribute(
            $replica,
            new Dn(self::USER_DN),
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(4);
    }

    /**
     * @return iterable<string, array{AclRules}>
     */
    public static function replicaReadyRulesProvider(): iterable
    {
        yield 'the default rules' => [self::defaultRules()];
        yield 'an empty policy given the credential protection and the replica grants' => [
            AclRules::fromEmpty()
                ->with(RulePresets::credentialProtection())
                ->with(RulePresets::replicaGrants()),
        ];
    }

    #[DataProvider('replicaSearchProvider')]
    public function test_only_a_rule_naming_nodes_decides_what_a_registered_replica_may_search(
        AclRules $rules,
        bool $isAllowed,
    ): void {
        $accessControl = new RuleBasedAccessControl($rules);
        $replica = NodeFixture::token(NodeFixture::entry());
        $entry = $this->entry(self::USER_DN);

        self::assertSame(
            [$isAllowed, $isAllowed],
            [
                $accessControl->isEntryVisible(
                    $replica,
                    $entry,
                ),
                $accessControl->readScope($replica)->isEntryVisible($entry),
            ],
        );
    }

    /**
     * @return iterable<string, array{AclRules, bool}>
     */
    public static function replicaSearchProvider(): iterable
    {
        $default = self::defaultRules();
        $isDenied = static fn(SubjectMatcherInterface $subject): AclRules => $default->prepend(OperationRule::deny(
            $subject,
            Target::any(),
            OperationType::Search,
        ));

        yield 'an entry under the default rules' => [
            $default,
            true,
        ];
        yield 'an entry hidden from anyone' => [
            $isDenied(Subject::anyone()),
            true,
        ];
        yield 'an entry hidden from a group that cannot be read' => [
            $isDenied(Subject::group('cn=staff,dc=foo,dc=bar')),
            true,
        ];
        yield 'no entry hidden from replicas' => [
            $isDenied(Subject::replicaNodes()),
            false,
        ];
        yield 'no entry hidden from that node' => [
            $isDenied(Subject::node('edge1')),
            false,
        ];
        yield 'an entry in the target of replicaGrants() on an empty policy' => [
            AclRules::fromEmpty()->with(RulePresets::replicaGrants(target: Target::dn(self::USER_DN))),
            true,
        ];
        yield 'no entry outside the target of replicaGrants() on an empty policy' => [
            AclRules::fromEmpty()->with(RulePresets::replicaGrants(target: Target::dn(self::OTHER_DN))),
            false,
        ];
    }

    public function test_the_credential_protection_holds_for_a_node_granted_full_access(): void
    {
        $accessControl = new RuleBasedAccessControl(
            AclRules::default()->with(RulePresets::fullAccess(Subject::replicaNodes())),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $accessControl->authorizeAttribute(
            NodeFixture::token(NodeFixture::entry()),
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Write,
        );
    }

    public function test_the_default_denies_the_monitor_entry_to_a_registered_replica(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->authorizeOperation(
            OperationType::Search,
            NodeFixture::token(NodeFixture::entry()),
            new Dn(ServerMonitorHandler::DN),
        );
    }

    #[DataProvider('nonReplicaProvider')]
    public function test_the_secure_default_grants_sync_to_no_one_but_a_registered_replica(TokenInterface $token): void
    {
        $accessControl = new RuleBasedAccessControl(self::defaultRules());

        self::assertFalse($accessControl->mayUseControl(
            $token,
            Control::OID_SYNC_REQUEST,
        ));
    }

    /**
     * @return iterable<string, array{TokenInterface}>
     */
    public static function nonReplicaProvider(): iterable
    {
        yield 'an ordinary identity' => [BindToken::fromDn(self::USER_DN)];
        yield 'a read-write node' => [NodeFixture::token(NodeFixture::entry(
            'main1',
            NodeRole::ReadWrite,
        ))];
    }

    /**
     * The forward operation carries no target of its own, so the same target bounds which entries it may reach.
     */
    public function test_replicaGrants_scopes_the_forwarded_policy_writes_to_its_target(): void
    {
        $replica = BindToken::fromSasl(
            'replica',
            new Dn('cn=replica,dc=foo,dc=bar'),
        );
        $accessControl = new RuleBasedAccessControl(
            AclRules::fromEmpty()->with(RulePresets::replicaGrants(
                Subject::dn('cn=replica,dc=foo,dc=bar'),
                Target::subtree('ou=replicated,dc=foo,dc=bar'),
            )),
        );

        $accessControl->authorizeAttribute(
            $replica,
            new Dn('cn=bob,ou=replicated,dc=foo,dc=bar'),
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            AttributeAccess::Write,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $accessControl->authorizeAttribute(
            $replica,
            new Dn('cn=admin,dc=foo,dc=bar'),
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            AttributeAccess::Write,
        );
    }

    public function test_replicaGrants_lets_the_replica_forward_a_lock_under_the_secure_default(): void
    {
        $accessControl = new RuleBasedAccessControl(
            self::defaultRules()->with(RulePresets::replicaGrants(
                Subject::dn('cn=replica,dc=foo,dc=bar'),
                Target::subtree('dc=foo,dc=bar'),
            )),
        );

        $accessControl->authorizeAttribute(
            BindToken::fromDn('cn=replica,dc=foo,dc=bar'),
            new Dn(self::USER_DN),
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_replicaGrants_lets_the_replica_forward_grace_logins(): void
    {
        $accessControl = new RuleBasedAccessControl(AclRules::fromEmpty()->with(RulePresets::replicaGrants(
            Subject::dn('cn=replica,dc=foo,dc=bar'),
        )));

        $accessControl->authorizeAttribute(
            BindToken::fromSasl(
                'replica',
                new Dn('cn=replica,dc=foo,dc=bar'),
            ),
            new Dn('cn=bob,dc=foo,dc=bar'),
            PasswordPolicyOid::NAME_PWD_GRACE_USE_TIME,
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_replicaGrants_adds_no_confidential_grant(): void
    {
        $rules = AclRules::fromEmpty()->with(RulePresets::replicaGrants(Subject::dn('cn=replica,dc=foo,dc=bar')));

        self::assertSame(
            [],
            $rules->getConfidentialAccessRules(),
        );
    }

    public function test_credentialProtection_lets_self_change_its_password_by_modify_on_an_empty_policy(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty()->with(RulePresets::credentialProtection()));

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['userPassword'],
        );
        $acl->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_credentialProtection_lets_an_administrator_change_any_password_on_an_empty_policy(): void
    {
        $acl = new RuleBasedAccessControl(self::withAdministrator(
            AclRules::fromEmpty()->with(RulePresets::credentialProtection()),
        ));

        $acl->authorizeModify(
            $this->admin(),
            new Dn(self::USER_DN),
            ['userPassword'],
        );
        $acl->authorizeAttribute(
            $this->admin(),
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Modify,
        );

        $this->addToAssertionCount(1);
    }

    public function test_credentialProtection_keeps_an_earlier_modify_deny(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::deny(
                    Subject::dn(self::USER_DN),
                    Target::any(),
                    OperationType::Modify,
                ),
            ],
        )->with(RulePresets::credentialProtection()));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['userPassword'],
        );
    }

    public function test_credentialProtection_grants_no_self_modify_of_another_attribute_an_allow_covers(): void
    {
        $acl = new RuleBasedAccessControl($this->authenticatedMayWriteTitle()->with(RulePresets::credentialProtection()));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['title'],
        );
    }

    public function test_credentialProtection_lets_self_change_its_password_named_with_an_option(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty()->with(RulePresets::credentialProtection()));

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['userPassword;x-tagged'],
        );

        $this->addToAssertionCount(1);
    }

    public function test_a_modify_changing_nothing_is_refused_under_attribute_modify_grants_alone(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty()->with(RulePresets::credentialProtection()));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            [],
        );
    }

    public function test_a_self_modify_of_a_personal_attribute_and_the_password_passes_with_both_grants(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty()->with(
            RulePresets::credentialProtection(),
            RulePresets::selfServiceWrites(),
        ));

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['displayName', 'userPassword'],
        );

        $this->addToAssertionCount(1);
    }

    public function test_an_attribute_modify_deny_ahead_of_an_operation_allow_refuses_a_modify_changing_it(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty(operations: [
            AttributeModifyRule::deny(
                Subject::anyone(),
                Target::any(),
                'title',
            ),
            OperationRule::allow(
                Subject::anyone(),
                Target::any(),
                OperationType::Modify,
            ),
        ]));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::OTHER_DN),
            ['description', 'title'],
        );
    }

    public function test_an_attribute_modify_deny_ahead_of_an_operation_allow_leaves_other_attributes_allowed(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty(operations: [
            AttributeModifyRule::deny(
                Subject::anyone(),
                Target::any(),
                'title',
            ),
            OperationRule::allow(
                Subject::anyone(),
                Target::any(),
                OperationType::Modify,
            ),
        ]));

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::OTHER_DN),
            ['description'],
        );

        $this->addToAssertionCount(1);
    }

    public function test_an_operation_deny_after_an_attribute_modify_allow_refuses_only_the_attributes_left_undecided(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty(operations: [
            AttributeModifyRule::allow(
                Subject::anyone(),
                Target::any(),
                'title',
            ),
            OperationRule::deny(
                Subject::anyone(),
                Target::any(),
                OperationType::Modify,
            ),
        ]));
        $acl->authorizeModify(
            $this->user(),
            new Dn(self::OTHER_DN),
            ['title'],
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::OTHER_DN),
            ['title', 'sn'],
        );
    }

    public function test_an_attribute_modify_deny_whose_subject_cannot_be_decided_refuses_a_modify_changing_it(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty(operations: [
            AttributeModifyRule::deny(
                Subject::callback(static fn(): bool => throw new RuntimeException('Unavailable.')),
                Target::any(),
                'title',
            ),
            OperationRule::allow(
                Subject::anyone(),
                Target::any(),
                OperationType::Modify,
            ),
        ]));
        $acl->authorizeModify(
            $this->user(),
            new Dn(self::OTHER_DN),
            ['description'],
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::OTHER_DN),
            ['title'],
        );
    }

    public function test_an_attribute_modify_rule_decides_no_other_operation(): void
    {
        $acl = new RuleBasedAccessControl(AclRules::fromEmpty(operations: [
            AttributeModifyRule::allow(
                Subject::anyone(),
                Target::any(),
                'title',
            ),
        ]));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeOperation(
            OperationType::Modify,
            $this->user(),
            new Dn(self::OTHER_DN),
        );
    }

    public function test_an_attribute_modify_rule_naming_no_attribute_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        AttributeModifyRule::allow(Subject::self());
    }

    public function test_an_attribute_modify_rule_naming_an_empty_attribute_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        AttributeModifyRule::allow(
            Subject::self(),
            Target::any(),
            'title',
            ';x-tag',
        );
    }

    public function test_credentialProtection_keeps_confidential_grants_made_earlier(): void
    {
        $existing = ConfidentialAccessRule::allowAny(Subject::dn(self::ADMIN_DN));
        $rules = AclRules::fromEmpty()
            ->append($existing)
            ->with(RulePresets::credentialProtection());

        self::assertContains(
            $existing,
            $rules->getConfidentialAccessRules(),
        );
    }

    #[DataProvider('passwordPolicyStateAttributeProvider')]
    public function test_default_grants_only_the_administrator_the_password_policy_state(string $attribute): void
    {
        self::assertTrue($this->subject->hasConfidentialAccess(
            $this->admin(),
            $attribute,
        ));
        self::assertFalse($this->subject->hasConfidentialAccess(
            $this->user(),
            $attribute,
        ));
    }

    #[DataProvider('passwordPolicyStateAttributeProvider')]
    public function test_default_without_an_administrator_grants_no_one_the_password_policy_state(
        string $attribute,
    ): void {
        $subject = new RuleBasedAccessControl(AclRules::default());

        self::assertFalse($subject->hasConfidentialAccess(
            $this->admin(),
            $attribute,
        ));
        self::assertFalse($subject->hasConfidentialAccess(
            $this->user(),
            $attribute,
        ));
    }

    #[DataProvider('passwordValueAttributeProvider')]
    public function test_default_grants_the_administrator_no_password_value(string $attribute): void
    {
        self::assertFalse($this->subject->hasConfidentialAccess(
            $this->admin(),
            $attribute,
        ));
    }

    #[DataProvider('passwordPolicyStateAttributeProvider')]
    public function test_passwordPolicyStateAccess_grants_the_subject_alongside_the_administrator(
        string $attribute,
    ): void {
        $subject = new RuleBasedAccessControl(
            self::defaultRules()
                ->with(RulePresets::passwordPolicyStateAccess(Subject::dn(self::OTHER_DN))),
        );

        self::assertTrue($subject->hasConfidentialAccess(
            BindToken::fromDn(self::OTHER_DN),
            $attribute,
        ));
        self::assertTrue($subject->hasConfidentialAccess(
            $this->admin(),
            $attribute,
        ));
        self::assertFalse($subject->hasConfidentialAccess(
            $this->user(),
            $attribute,
        ));
    }

    #[DataProvider('passwordValueAttributeProvider')]
    public function test_passwordPolicyStateAccess_grants_no_password_value(string $attribute): void
    {
        $subject = new RuleBasedAccessControl(
            AclRules::fromEmpty()->with(RulePresets::passwordPolicyStateAccess(Subject::dn(self::OTHER_DN))),
        );

        self::assertFalse($subject->hasConfidentialAccess(
            BindToken::fromDn(self::OTHER_DN),
            $attribute,
        ));
    }

    #[DataProvider('withheldAttributeProvider')]
    public function test_withheldAttributes_keeps_the_subject_from_reading_each_attribute_on_any_entry(
        string $attribute,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->withheldFromUser()->authorizeAttribute(
            $this->user(),
            new Dn(self::OTHER_DN),
            $attribute,
            AttributeAccess::Read,
        );
    }

    #[DataProvider('withheldAttributeProvider')]
    public function test_withheldAttributes_keeps_the_subject_from_filtering_on_each_attribute(string $attribute): void
    {
        self::assertFalse($this->withheldFromUser()->mayFilterOnAttribute(
            $this->user(),
            $attribute,
        ));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function withheldAttributeProvider(): iterable
    {
        yield 'the first named' => ['mail'];
        yield 'a later one' => ['mobile'];
    }

    public function test_withheldAttributes_leaves_another_identity_able_to_read_and_filter(): void
    {
        $subject = $this->withheldFromUser();

        self::assertSame(
            [
                true,
                true,
            ],
            [
                $subject->isAttributeReadable(
                    BindToken::fromDn(self::OTHER_DN),
                    new Dn(self::USER_DN),
                    'mail',
                ),
                $subject->mayFilterOnAttribute(
                    BindToken::fromDn(self::OTHER_DN),
                    'mail',
                ),
            ],
        );
    }

    public function test_withheldAttributes_matches_ahead_of_an_earlier_grant(): void
    {
        $subject = new RuleBasedAccessControl(
            AclRules::fromEmpty()
                ->append(AttributeRule::allow(
                    Subject::dn(self::USER_DN),
                    Target::any(),
                    'mail',
                )->forRead())
                ->append(FilterAccessRule::allow(
                    Subject::dn(self::USER_DN),
                    'mail',
                ))
                ->with(RulePresets::withheldAttributes(
                    Subject::dn(self::USER_DN),
                    'mail',
                )),
        );

        self::assertSame(
            [
                false,
                false,
            ],
            [
                $subject->isAttributeReadable(
                    $this->user(),
                    new Dn(self::OTHER_DN),
                    'mail',
                ),
                $subject->mayFilterOnAttribute(
                    $this->user(),
                    'mail',
                ),
            ],
        );
    }

    public function test_withheldAttributes_leaves_writes_to_other_rules(): void
    {
        $subject = new RuleBasedAccessControl(
            AclRules::fromEmpty()
                ->append(AttributeRule::allow(
                    Subject::dn(self::USER_DN),
                    Target::any(),
                    'mail',
                )->forWrite())
                ->with(RulePresets::withheldAttributes(
                    Subject::dn(self::USER_DN),
                    'mail',
                )),
        );

        $subject->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'mail',
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_withheldAttributes_refuses_a_subject_that_needs_an_entry(): void
    {
        $this->expectException(InvalidArgumentException::class);

        AclRules::fromEmpty()->with(RulePresets::withheldAttributes(
            Subject::self(),
            'mail',
        ));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function passwordPolicyStateAttributeProvider(): iterable
    {
        foreach (RulePresets::PASSWORD_POLICY_STATE_ATTRIBUTES as $attribute) {
            yield $attribute => [$attribute];
        }
    }

    public function test_replicaGrants_appends_to_existing_control_rules(): void
    {
        $existing = ControlRule::allow(Subject::dn(self::ADMIN_DN));
        $rules = AclRules::fromEmpty(controls: [$existing])
            ->with(RulePresets::replicaGrants(Subject::dn('cn=replica,dc=foo,dc=bar')));

        self::assertSame(
            $existing,
            $rules->getControlRules()[0],
        );
        self::assertCount(
            2,
            $rules->getControlRules(),
        );
    }

    public function test_default_denies_writing_another_userPassword(): void
    {
        $this->expectException(OperationException::class);

        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::OTHER_DN),
            'userPassword',
            AttributeAccess::Write,
        );
    }

    public function test_default_lets_admin_write_another_userPassword(): void
    {
        $this->subject->authorizeAttribute(
            $this->admin(),
            new Dn(self::OTHER_DN),
            'userPassword',
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function administratorOnlyAttributeProvider(): array
    {
        return [
            'the account lock' => [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
            'the assigned policy' => [PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY],
        ];
    }

    #[DataProvider('administratorOnlyAttributeProvider')]
    public function test_default_lets_the_administrator_write_the_lock_and_policy_of_an_account(string $attribute): void
    {
        $this->subject->authorizeAttribute(
            $this->admin(),
            new Dn(self::OTHER_DN),
            $attribute,
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    #[DataProvider('administratorOnlyAttributeProvider')]
    public function test_default_denies_an_identity_writing_its_own_lock_or_policy(string $attribute): void
    {
        $this->expectException(OperationException::class);

        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            $attribute,
            AttributeAccess::Write,
        );
    }

    public function test_the_recorded_administrators_outlast_replacing_every_rule(): void
    {
        $admin = Subject::dn(self::ADMIN_DN);

        $rules = AclRules::default()
            ->replaceAdministrators($admin)
            ->replaceOperationRules()
            ->replaceAttributeRules()
            ->replaceControlRules()
            ->replaceExtendedOperationRules()
            ->replaceConfidentialAccess()
            ->replaceRelocationRules()
            ->replaceFilterAccess()
            ->append(OperationRule::allow(Subject::anyone()));

        self::assertSame(
            [$admin],
            $rules->getAdministrators(),
        );
    }

    #[DataProvider('administratorOnlyAttributeProvider')]
    public function test_full_access_does_not_extend_to_the_lock_or_policy(string $attribute): void
    {
        $accessControl = new RuleBasedAccessControl(
            self::defaultRules()->with(RulePresets::fullAccess(Subject::dn(self::OTHER_DN))),
        );
        $delegate = BindToken::fromDn(self::OTHER_DN);
        $accessControl->authorizeAttribute(
            $delegate,
            new Dn(self::USER_DN),
            'description',
            AttributeAccess::Write,
        );

        $this->expectException(OperationException::class);

        $accessControl->authorizeAttribute(
            $delegate,
            new Dn(self::USER_DN),
            $attribute,
            AttributeAccess::Write,
        );
    }

    public function test_accountUnlock_lets_the_subject_modify_the_lock_in_its_target(): void
    {
        $accessControl = $this->unlockGrantedOverUser();

        $accessControl->authorizeModify(
            $this->helpdesk(),
            new Dn(self::USER_DN),
            [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
        );
        $accessControl->authorizeAttribute(
            $this->helpdesk(),
            new Dn(self::USER_DN),
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_accountUnlock_grants_no_modify_of_another_attribute_an_allow_covers(): void
    {
        $accessControl = new RuleBasedAccessControl($this->authenticatedMayWriteTitle()->with(RulePresets::accountUnlock(
            Subject::dn(self::HELPDESK_DN),
            Target::dn(self::USER_DN),
        )));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $accessControl->authorizeModify(
            $this->helpdesk(),
            new Dn(self::USER_DN),
            ['title'],
        );
    }

    public function test_accountUnlock_does_not_reach_the_lock_outside_its_target(): void
    {
        $this->expectException(OperationException::class);

        $this->unlockGrantedOverUser()->authorizeAttribute(
            $this->helpdesk(),
            new Dn(self::OTHER_DN),
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            AttributeAccess::Write,
        );
    }

    public function test_accountUnlock_grants_no_other_attribute_write(): void
    {
        $this->expectException(OperationException::class);

        $this->unlockGrantedOverUser()->authorizeAttribute(
            $this->helpdesk(),
            new Dn(self::USER_DN),
            'description',
            AttributeAccess::Write,
        );
    }

    public function test_accountUnlock_lets_the_subject_read_the_lock_and_no_other_state(): void
    {
        $accessControl = $this->unlockGrantedOverUser();

        self::assertTrue($accessControl->hasConfidentialAccess(
            $this->helpdesk(),
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
        ));
        self::assertFalse($accessControl->hasConfidentialAccess(
            $this->helpdesk(),
            PasswordPolicyOid::NAME_PWD_FAILURE_TIME,
        ));
    }

    public function test_default_restricts_modifying_a_password_to_self_or_admin(): void
    {
        $this->subject->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['userPassword'],
        );
        $this->subject->authorizeModify(
            $this->admin(),
            new Dn(self::OTHER_DN),
            ['userPassword'],
        );

        $this->expectException(OperationException::class);
        $this->subject->authorizeModify(
            $this->user(),
            new Dn(self::OTHER_DN),
            ['userPassword'],
        );
    }

    public function test_default_allows_authenticated_reads_of_any_entry(): void
    {
        $this->subject->authorizeOperation(
            OperationType::Search,
            $this->user(),
            new Dn(self::OTHER_DN),
        );
        $this->subject->authorizeOperation(
            OperationType::Compare,
            $this->user(),
            new Dn(self::OTHER_DN),
        );

        $this->addToAssertionCount(1);
    }

    public function test_default_allows_an_identity_to_modify_its_own_password(): void
    {
        $this->subject->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['userPassword'],
        );

        $this->addToAssertionCount(1);
    }

    public function test_default_denies_an_identity_a_modify_of_anything_else_on_its_own_entry(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['displayName'],
        );
    }

    public function test_default_denies_modifying_another_entry(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->authorizeOperation(
            OperationType::Modify,
            $this->user(),
            new Dn(self::OTHER_DN),
        );
    }

    /**
     * Writing member on a group entry would otherwise let an identity grant itself that group's rules.
     */
    public function test_default_denies_granting_yourself_group_membership(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn('cn=admins,dc=foo,dc=bar'),
            'member',
            AttributeAccess::Write,
        );
    }

    public function test_default_denies_self_service_on_personal_attributes(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'displayName',
            AttributeAccess::Write,
        );
    }

    public function test_selfServiceWrites_allows_self_service_on_personal_attributes(): void
    {
        $this->selfService()->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'displayName',
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_selfServiceWrites_denies_self_service_on_anything_else(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->selfService()->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'mail',
            AttributeAccess::Write,
        );
    }

    public function test_selfServiceWrites_honors_a_given_attribute_set(): void
    {
        $this->selfService(['mail'])->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'mail',
            AttributeAccess::Write,
        );

        $this->addToAssertionCount(1);
    }

    public function test_selfServiceWrites_denies_a_shipped_attribute_left_out_of_a_given_set(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->selfService(['mail'])->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'displayName',
            AttributeAccess::Write,
        );
    }

    public function test_selfServiceWrites_grants_no_self_modify_of_another_attribute_an_allow_covers(): void
    {
        $acl = new RuleBasedAccessControl($this->authenticatedMayWriteTitle()->with(RulePresets::selfServiceWrites()));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['title'],
        );
    }

    public function test_selfServiceWrites_with_an_empty_set_grants_no_self_modify(): void
    {
        $acl = new RuleBasedAccessControl($this->authenticatedMayWriteTitle()->with(RulePresets::selfServiceWrites([])));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeModify(
            $this->user(),
            new Dn(self::USER_DN),
            ['title'],
        );
    }

    public function test_selfServiceWrites_with_an_empty_set_grants_no_self_write(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->selfService([])->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'displayName',
            AttributeAccess::Write,
        );
    }

    public function test_selfServiceWrites_with_an_empty_set_still_denies_sensitive_attributes(): void
    {
        $acl = $this->selfService([]);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'objectClass',
            AttributeAccess::Write,
        );
    }

    public function test_append_files_each_rule_into_the_list_of_its_kind_after_those_present(): void
    {
        $present = OperationRule::allow(Subject::dn(self::ADMIN_DN));
        $operation = OperationRule::deny(Subject::anyone());
        $attribute = AttributeRule::allow(Subject::self());
        $control = ControlRule::allow(Subject::self());

        $rules = AclRules::fromEmpty(operations: [$present])->append(
            $attribute,
            $operation,
            $control,
        );

        self::assertSame(
            [
                [$present, $operation],
                [$attribute],
                [$control],
            ],
            [
                $rules->getOperationRules(),
                $rules->getAttributeRules(),
                $rules->getControlRules(),
            ],
        );
    }

    public function test_prepend_files_rules_ahead_of_those_present_keeping_their_order(): void
    {
        $present = OperationRule::allow(Subject::dn(self::ADMIN_DN));
        $first = OperationRule::deny(Subject::anyone());
        $second = AttributeModifyRule::allow(
            Subject::self(),
            Target::any(),
            'title',
        );

        self::assertSame(
            [$first, $second, $present],
            AclRules::fromEmpty(operations: [$present])->prepend(
                $first,
                $second,
            )->getOperationRules(),
        );
    }

    public function test_prepend_files_rules_of_several_kinds_ahead_of_those_present_in_each_list(): void
    {
        $presentOperation = OperationRule::allow(Subject::dn(self::ADMIN_DN));
        $presentAttribute = AttributeRule::allow(Subject::dn(self::ADMIN_DN));
        $operation = OperationRule::deny(Subject::anyone());
        $attribute = AttributeRule::deny(Subject::anyone());

        $rules = AclRules::fromEmpty(
            operations: [$presentOperation],
            attributes: [$presentAttribute],
        )->prepend(
            $operation,
            $attribute,
        );

        self::assertSame(
            [
                [$operation, $presentOperation],
                [$attribute, $presentAttribute],
            ],
            [
                $rules->getOperationRules(),
                $rules->getAttributeRules(),
            ],
        );
    }

    public function test_prepending_keeps_the_recorded_administrators(): void
    {
        $admin = Subject::dn(self::ADMIN_DN);

        self::assertSame(
            [$admin],
            AclRules::fromEmpty()
                ->replaceAdministrators($admin)
                ->prepend(OperationRule::deny(Subject::anyone()))
                ->getAdministrators(),
        );
    }

    public function test_appending_keeps_the_recorded_administrators(): void
    {
        $admin = Subject::dn(self::ADMIN_DN);

        self::assertSame(
            [$admin],
            AclRules::fromEmpty()
                ->replaceAdministrators($admin)
                ->append(OperationRule::allow(Subject::anyone()))
                ->getAdministrators(),
        );
    }

    public function test_a_rule_of_a_kind_no_list_holds_is_refused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        AclRules::fromEmpty()->append(new class implements AclRuleInterface {
            public function getEffect(): Effect
            {
                return Effect::Allow;
            }

            public function getSubject(): SubjectMatcherInterface
            {
                return Subject::anyone();
            }

            public function getName(): ?string
            {
                return null;
            }

            public function named(?string $name): static
            {
                return $this;
            }
        });
    }

    public function test_every_rule_of_the_secure_default_is_named_as_built_in(): void
    {
        $rules = self::defaultRules();
        $names = array_map(
            static fn(AclRuleInterface $rule): ?string => $rule->getName(),
            [
                ...$rules->getOperationRules(),
                ...$rules->getAttributeRules(),
                ...$rules->getControlRules(),
                ...$rules->getExtendedOperationRules(),
                ...$rules->getConfidentialAccessRules(),
                ...$rules->getRelocationRules(),
                ...$rules->getFilterAccessRules(),
            ],
        );
        $distinct = array_values(array_unique($names));
        sort($distinct);

        self::assertSame(
            [
                'built-in:administrators',
                'built-in:authenticated-reads',
                'built-in:credential-protection',
                'built-in:monitor-access',
                'built-in:replicas',
                'built-in:self-password',
            ],
            $distinct,
        );
    }

    #[DataProvider('defaultRefusalProvider')]
    public function test_a_refusal_of_the_secure_default_names_its_rule(
        string $attribute,
        string $dn,
        string $rule,
    ): void {
        try {
            (new RuleBasedAccessControl(self::defaultRules()))->authorizeAttribute(
                BindToken::fromDn(self::USER_DN),
                new Dn($dn),
                $attribute,
                AttributeAccess::Write,
            );
            self::fail('The write should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                $rule,
                AccessDeniedException::ruleBehind($e),
            );
        }
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function defaultRefusalProvider(): iterable
    {
        yield 'the password of another' => [
            'userPassword',
            self::OTHER_DN,
            'built-in:credential-protection',
        ];
        yield 'an attribute of its own no rule grants' => [
            'title',
            self::USER_DN,
            'built-in:no-rule',
        ];
    }

    public function test_the_full_access_preset_names_no_rule(): void
    {
        $rules = AclRules::fromEmpty()->with(RulePresets::fullAccess(Subject::dn(self::ADMIN_DN)));

        self::assertSame(
            [null, null, null],
            array_map(
                static fn(AclRuleInterface $rule): ?string => $rule->getName(),
                [
                    ...$rules->getOperationRules(),
                    ...$rules->getAttributeRules(),
                    ...$rules->getRelocationRules(),
                ],
            ),
        );
    }

    public function test_the_monitor_access_preset_names_no_rule(): void
    {
        $rules = AclRules::fromEmpty()->with(RulePresets::monitorAccess(Subject::dn(self::ADMIN_DN)));

        self::assertSame(
            [null, null],
            array_map(
                static fn(AclRuleInterface $rule): ?string => $rule->getName(),
                $rules->getOperationRules(),
            ),
        );
    }

    public function test_with_applies_presets_in_order(): void
    {
        $first = OperationRule::allow(Subject::dn(self::ADMIN_DN));
        $second = OperationRule::deny(Subject::anyone());

        self::assertSame(
            [$first, $second],
            AclRules::fromEmpty()->with(
                $this->appending($first),
                $this->appending($second),
            )->getOperationRules(),
        );
    }

    public function test_default_denies_anonymous(): void
    {
        $this->expectException(OperationException::class);

        $this->subject->authorizeOperation(
            OperationType::Search,
            new AnonToken(),
            new Dn(self::OTHER_DN),
        );
    }

    public function test_default_restricts_privileged_extended_ops_to_admin(): void
    {
        $this->subject->authorizeExtendedOperation(
            $this->admin(),
            '1.3.6.1.4.1.1.1',
        );

        $this->expectException(OperationException::class);
        $this->subject->authorizeExtendedOperation(
            $this->user(),
            '1.3.6.1.4.1.1.1',
        );
    }

    #[DataProvider('passwordValueAttributeProvider')]
    public function test_default_strips_a_password_value_from_another_users_read(string $attribute): void
    {
        $scope = $this->subject->readScope($this->user());
        $entry = $this->entry(self::OTHER_DN);

        self::assertTrue($scope->isEntryVisible($entry));

        $readable = $scope->readable($entry);

        self::assertNull($readable->get($attribute));
        self::assertNotNull($readable->get('cn'));
    }

    #[DataProvider('passwordValueAttributeProvider')]
    public function test_default_strips_a_password_value_from_self_read(string $attribute): void
    {
        $scope = $this->subject->readScope($this->user());
        $entry = $this->entry(self::USER_DN);

        self::assertTrue($scope->isEntryVisible($entry));
        self::assertNull($scope->readable($entry)->get($attribute));
    }

    #[DataProvider('passwordValueAttributeProvider')]
    public function test_default_strips_a_password_value_from_the_administrators_read(string $attribute): void
    {
        $scope = $this->subject->readScope($this->admin());

        self::assertNull($scope->readable($this->entry(self::OTHER_DN))->get($attribute));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function passwordValueAttributeProvider(): iterable
    {
        yield 'userPassword' => ['userPassword'];
        yield 'pwdHistory' => [PasswordPolicyOid::NAME_PWD_HISTORY];
    }

    public function test_default_lets_self_write_but_not_read_its_userPassword(): void
    {
        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Write,
        );

        $this->expectException(OperationException::class);
        $this->subject->authorizeAttribute(
            $this->user(),
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Read,
        );
    }

    public function test_default_restricts_the_monitor_entry_to_the_administrator(): void
    {
        $this->subject->authorizeOperation(
            OperationType::Search,
            $this->admin(),
            new Dn(ServerMonitorHandler::DN),
        );

        $this->addToAssertionCount(1);
    }

    public function test_default_denies_the_monitor_entry_to_an_ordinary_identity(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->subject->authorizeOperation(
            OperationType::Search,
            $this->user(),
            new Dn(ServerMonitorHandler::DN),
        );
    }

    public function test_monitorAccess_can_loosen_the_default(): void
    {
        $acl = new RuleBasedAccessControl(
            self::defaultRules()
                ->with(RulePresets::monitorAccess(Subject::authenticated())),
        );

        $acl->authorizeOperation(
            OperationType::Search,
            $this->user(),
            new Dn(ServerMonitorHandler::DN),
        );

        $this->addToAssertionCount(1);
    }

    public function test_monitorAccess_given_no_subject_denies_everyone(): void
    {
        $acl = new RuleBasedAccessControl(
            self::defaultRules()
                ->with(RulePresets::monitorAccess(null)),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeOperation(
            OperationType::Search,
            $this->admin(),
            new Dn(ServerMonitorHandler::DN),
        );
    }

    public function test_subschemaAccess_can_tighten_to_the_administrator(): void
    {
        $acl = new RuleBasedAccessControl(
            self::defaultRules()
                ->with(RulePresets::subschemaAccess(Subject::dn(self::ADMIN_DN))),
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $acl->authorizeOperation(
            OperationType::Search,
            $this->user(),
            new Dn('cn=Subschema'),
        );
    }

    public function test_subschemaAccess_can_loosen_to_anyone(): void
    {
        $acl = new RuleBasedAccessControl(
            self::defaultRules()
                ->with(RulePresets::subschemaAccess(Subject::anyone())),
        );

        $acl->authorizeOperation(
            OperationType::Search,
            new AnonToken(),
            new Dn('cn=Subschema'),
        );

        $this->addToAssertionCount(1);
    }

    public function test_replaceAttributeRules_discards_the_credential_protection(): void
    {
        $rules = self::defaultRules()
            ->replaceAttributeRules(AttributeRule::allow(
                Subject::authenticated(),
                Target::any(),
                'description',
            )->forWrite());

        self::assertSame(
            ['description'],
            array_merge(...array_map(
                static fn(AttributeRule $rule): array => $rule->getAttributes(),
                $rules->getAttributeRules(),
            )),
        );
    }

    public function test_appending_an_attribute_rule_keeps_the_credential_protection(): void
    {
        $rules = self::defaultRules()
            ->append(AttributeRule::allow(
                Subject::authenticated(),
                Target::any(),
                'description',
            )->forWrite());

        // userPassword must still be unreadable to everyone once another rule has been added.
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        (new RuleBasedAccessControl($rules))->authorizeAttribute(
            $this->admin(),
            new Dn(self::USER_DN),
            'userPassword',
            AttributeAccess::Read,
        );
    }

    public function test_appending_a_control_rule_leaves_existing_rules_matching_first(): void
    {
        $rules = AclRules::fromEmpty()
            ->append(ControlRule::deny(
                Subject::anyone(),
                Target::any(),
                Control::OID_PROXY_AUTHORIZATION,
            ))
            ->append(ControlRule::allow(
                Subject::anyone(),
                Target::any(),
                Control::OID_PROXY_AUTHORIZATION,
            ));

        self::assertFalse((new RuleBasedAccessControl($rules))->mayUseControl(
            $this->user(),
            Control::OID_PROXY_AUTHORIZATION,
        ));
    }

    public function test_prepending_a_control_rule_matches_ahead_of_existing_rules(): void
    {
        $rules = AclRules::fromEmpty()
            ->append(ControlRule::allow(
                Subject::anyone(),
                Target::any(),
                Control::OID_PROXY_AUTHORIZATION,
            ))
            ->prepend(ControlRule::deny(
                Subject::anyone(),
                Target::any(),
                Control::OID_PROXY_AUTHORIZATION,
            ));

        self::assertFalse((new RuleBasedAccessControl($rules))->mayUseControl(
            $this->user(),
            Control::OID_PROXY_AUTHORIZATION,
        ));
    }

    public function test_relocation_is_denied_under_the_secure_default(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::default());

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject->authorizeRelocation(
            $this->user(),
            new Dn('ou=people,dc=foo,dc=bar'),
            RelocationAccess::Out,
        );
    }

    public function test_full_access_grants_relocation(): void
    {
        $this->expectNotToPerformAssertions();

        $rules = AclRules::default()
            ->with(RulePresets::fullAccess(Subject::dn(self::ADMIN_DN)));

        (new RuleBasedAccessControl($rules))->authorizeRelocation(
            $this->admin(),
            new Dn('ou=people,dc=foo,dc=bar'),
            RelocationAccess::Out,
        );
    }

    public function test_appended_relocation_rules_keep_the_ones_already_present(): void
    {
        $rules = AclRules::fromEmpty()
            ->append(RelocationRule::deny(Subject::anyone()))
            ->append(RelocationRule::allow(Subject::anyone()));

        self::assertCount(
            2,
            $rules->getRelocationRules(),
        );

        // The deny was appended first, so it matches first.
        self::expectException(OperationException::class);
        (new RuleBasedAccessControl($rules))->authorizeRelocation(
            $this->user(),
            new Dn('ou=people,dc=foo,dc=bar'),
            RelocationAccess::Out,
        );
    }

    private function appending(OperationRule $rule): AclPresetInterface
    {
        return new class ($rule) implements AclPresetInterface {
            public function __construct(private readonly OperationRule $rule) {}

            public function applyTo(AclRules $rules): AclRules
            {
                return $rules->append($this->rule);
            }
        };
    }

    private function user(): TokenInterface
    {
        return BindToken::fromDn(self::USER_DN);
    }

    private function admin(): TokenInterface
    {
        return BindToken::fromDn(self::ADMIN_DN);
    }

    private static function defaultRules(): AclRules
    {
        return self::withAdministrator(AclRules::default());
    }

    private static function withAdministrator(AclRules $rules): AclRules
    {
        $schema = SchemaResource::Core->load();
        $names = new AclRuleNames(
            $schema,
            new AttributeTypeSpelling($schema),
            new AccessSettings([self::ADMIN_DN]),
        );

        return $names->canonicalize($rules);
    }

    /**
     * @param list<string> $attributes
     */
    private function selfService(array $attributes = RulePresets::SELF_WRITABLE_ATTRIBUTES): RuleBasedAccessControl
    {
        return new RuleBasedAccessControl(
            self::defaultRules()->with(RulePresets::selfServiceWrites($attributes)),
        );
    }

    /**
     * Any authenticated identity may write title, wherever an operation rule lets it Modify.
     */
    private function authenticatedMayWriteTitle(): AclRules
    {
        return AclRules::fromEmpty(attributes: [
            AttributeRule::allow(
                Subject::authenticated(),
                Target::any(),
                'title',
            )->forWrite(),
        ]);
    }

    private function helpdesk(): TokenInterface
    {
        return BindToken::fromDn(self::HELPDESK_DN);
    }

    private function unlockGrantedOverUser(): RuleBasedAccessControl
    {
        return new RuleBasedAccessControl(self::defaultRules()->with(
            RulePresets::accountUnlock(
                Subject::dn(self::HELPDESK_DN),
                Target::dn(self::USER_DN),
            ),
        ));
    }

    private function withheldFromUser(): RuleBasedAccessControl
    {
        return new RuleBasedAccessControl(self::defaultRules()->with(
            RulePresets::withheldAttributes(
                Subject::dn(self::USER_DN),
                'mail',
                'mobile',
            ),
        ));
    }

    private function entry(string $dn): Entry
    {
        return new Entry(
            new Dn($dn),
            new Attribute('cn', 'x'),
            new Attribute('userPassword', '{SHA}secret'),
            new Attribute(
                PasswordPolicyOid::NAME_PWD_HISTORY,
                '20260101000000Z#1.3.6.1.4.1.1466.115.121.1.40#6#old-pw',
            ),
        );
    }
}
