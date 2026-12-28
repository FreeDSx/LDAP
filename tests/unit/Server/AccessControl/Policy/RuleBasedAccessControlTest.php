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

use Closure;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\Rule\AclRuleInterface;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeModifyRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ConfidentialAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\EntrylessRight;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\FilterAccessRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\BackendAwareInterface;
use FreeDSx\Ldap\Server\AccessControl\Subject\AnySubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\SelfSubjectMatcher;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\AccessControl\Target\DnTargetMatcher;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\AccessControl\UndecidableSubjectMatcher;

final class RuleBasedAccessControlTest extends TestCase
{
    private Dn $dn;

    private TokenInterface $bindToken;

    protected function setUp(): void
    {
        $this->dn = new Dn('dc=foo,dc=bar');
        $this->bindToken = BindToken::fromDn(
            'cn=admin,dc=foo,dc=bar',
        );
    }

    public function test_it_should_allow_when_first_matching_rule_is_allow(): void
    {
        $this->expectNotToPerformAssertions();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::allow(new AnySubjectMatcher()),
            ],
        ));

        $subject->authorizeOperation(
            OperationType::Search,
            $this->bindToken,
            $this->dn,
        );
    }

    public function test_it_should_deny_when_first_matching_rule_is_deny(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::deny(new AnySubjectMatcher()),
            ],
        ));

        $subject->authorizeOperation(
            OperationType::Search,
            $this->bindToken,
            $this->dn,
        );
    }

    public function test_it_should_deny_when_no_rules_match(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty());

        $subject->authorizeOperation(
            OperationType::Search,
            $this->bindToken,
            $this->dn,
        );
    }

    public function test_it_should_allow_when_a_rule_permits_anyone(): void
    {
        $this->expectNotToPerformAssertions();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
        ));

        $subject->authorizeOperation(
            OperationType::Search,
            $this->bindToken,
            $this->dn,
        );
    }

    public function test_it_should_skip_rule_when_operation_type_does_not_match(): void
    {
        $this->expectException(OperationException::class);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    OperationType::Add,
                ),
            ],
        ));

        $subject->authorizeOperation(
            OperationType::Search,
            $this->bindToken,
            $this->dn,
        );
    }

    public function test_it_should_apply_rule_when_operation_type_matches(): void
    {
        $this->expectNotToPerformAssertions();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    OperationType::Search,
                ),
            ],
        ));

        $subject->authorizeOperation(
            OperationType::Search,
            $this->bindToken,
            $this->dn,
        );
    }

    public function test_it_should_apply_rule_with_empty_operations_list_to_all_operation_types(): void
    {
        $this->expectNotToPerformAssertions();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::allow(new AnySubjectMatcher()),
            ],
        ));

        foreach (OperationType::cases() as $type) {
            $subject->authorizeOperation(
                $type,
                $this->bindToken,
                $this->dn,
            );
        }
    }

    public function test_it_should_use_first_match_when_deny_rule_precedes_allow_rule(): void
    {
        $this->expectException(OperationException::class);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::deny(new AnySubjectMatcher()),
                OperationRule::allow(new AnySubjectMatcher()),
            ],
        ));

        $subject->authorizeOperation(
            OperationType::Search,
            $this->bindToken,
            $this->dn,
        );
    }

    public function test_may_use_control_is_true_when_an_allow_rule_matches_the_subject(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
            ],
        ));

        self::assertTrue($subject->mayUseControl(
            $this->bindToken,
            Control::OID_PROXY_AUTHORIZATION,
        ));
    }

    public function test_may_use_control_is_false_when_no_rule_grants_the_control(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_RELAX_RULES,
                ),
            ],
        ));

        self::assertFalse($subject->mayUseControl(
            $this->bindToken,
            Control::OID_PROXY_AUTHORIZATION,
        ));
    }

    public function test_may_use_control_honours_an_earlier_deny_over_a_later_allow(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
                ControlRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
            ],
        ));

        self::assertFalse($subject->mayUseControl(
            $this->bindToken,
            Control::OID_PROXY_AUTHORIZATION,
        ));
    }

    public function test_a_control_denied_on_one_entry_may_be_used_on_the_others(): void
    {
        $denied = new Dn('cn=admin,dc=foo,dc=bar');
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::deny(
                    new AnySubjectMatcher(),
                    new DnTargetMatcher($denied->toString()),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
                ControlRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
            ],
        ));

        self::assertTrue($subject->mayUseControl(
            $this->bindToken,
            Control::OID_PROXY_AUTHORIZATION,
        ));

        $this->expectException(AccessDeniedException::class);

        $subject->authorizeControl(
            $this->bindToken,
            $denied,
            Control::OID_PROXY_AUTHORIZATION,
        );
    }

    public function test_a_control_denied_on_one_entry_and_allowed_on_none_may_not_be_used(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::deny(
                    new AnySubjectMatcher(),
                    new DnTargetMatcher('cn=admin,dc=foo,dc=bar'),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
            ],
        ));

        self::assertFalse($subject->mayUseControl(
            $this->bindToken,
            Control::OID_PROXY_AUTHORIZATION,
        ));
    }

    public function test_may_use_control_agrees_with_authorize_control_on_the_same_rules(): void
    {
        $rules = AclRules::fromEmpty(
            controls: [
                ControlRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
                ControlRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
            ],
        );
        $subject = new RuleBasedAccessControl($rules);

        $authorized = true;
        try {
            $subject->authorizeControl(
                $this->bindToken,
                new Dn('cn=foo,dc=foo,dc=bar'),
                Control::OID_PROXY_AUTHORIZATION,
            );
        } catch (OperationException) {
            $authorized = false;
        }

        self::assertSame(
            $authorized,
            $subject->mayUseControl(
                $this->bindToken,
                Control::OID_PROXY_AUTHORIZATION,
            ),
        );
    }

    public function test_may_use_control_is_false_for_an_unauthenticated_token(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
            ],
        ));

        self::assertFalse($subject->mayUseControl(
            new AnonToken(),
            Control::OID_PROXY_AUTHORIZATION,
        ));
    }

    public function test_readable_keeps_the_same_entry_when_there_are_no_attribute_rules(): void
    {
        $entry = Entry::create('dc=foo,dc=bar', ['cn' => 'foo']);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertSame($entry, $result);
    }

    public function test_readable_drops_an_attribute_a_deny_rule_matches(): void
    {
        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo', 'userpassword' => 'secret'],
        );

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    'userPassword',
                ),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertNotNull($result);
        self::assertNull($result->get('userPassword'));
        self::assertNotNull($result->get('cn'));
    }

    public function test_readable_keeps_an_attribute_when_an_allow_rule_precedes_a_deny_rule(): void
    {
        $matchingSubject = $this->createMock(SubjectMatcherInterface::class);
        $matchingSubject->method('matches')->willReturn(true);

        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['userpassword' => 'secret'],
        );

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::allow(
                    $matchingSubject,
                    new AnyTargetMatcher(),
                    'userPassword',
                ),
                AttributeRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    'userPassword',
                ),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertNotNull($result);
        self::assertNotNull($result->get('userPassword'));
    }

    public function test_readable_keeps_an_attribute_no_rule_matches(): void
    {
        $nonMatchingSubject = $this->createMock(SubjectMatcherInterface::class);
        $nonMatchingSubject->method('matches')->willReturn(false);

        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo'],
        );

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::deny(
                    $nonMatchingSubject,
                    new AnyTargetMatcher(),
                    'cn',
                ),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertNotNull($result);
        self::assertNotNull($result->get('cn'));
    }

    public function test_readable_keeps_the_same_entry_when_every_attribute_is_allowed(): void
    {
        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo'],
        );

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    'cn',
                ),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertSame($entry, $result);
    }

    public function test_readable_drops_every_attribute_for_a_deny_rule_naming_none(): void
    {
        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo', 'sn' => 'bar'],
        );

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::deny(new AnySubjectMatcher()),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertNotNull($result);
        self::assertEmpty($result->getAttributes());
    }

    public function test_a_rule_naming_another_attribute_never_consults_its_subject(): void
    {
        $spy = new class implements SubjectMatcherInterface {
            public int $calls = 0;

            public function matches(
                TokenInterface $token,
                ?Dn $targetDn,
            ): bool {
                $this->calls++;

                return true;
            }
        };
        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo', 'sn' => 'bar'],
        );
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::deny(
                    $spy,
                    new AnyTargetMatcher(),
                    'mail',
                )->forRead(),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertSame(
            $entry,
            $result,
        );
        self::assertSame(
            0,
            $spy->calls,
        );
    }

    public function test_a_deny_naming_no_attribute_ahead_of_a_named_allow_withholds_it(): void
    {
        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo'],
        );
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::deny(new AnySubjectMatcher())->forRead(),
                AttributeRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    'cn',
                )->forRead(),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertNotNull($result);
        self::assertNull($result->get('cn'));
    }

    public function test_write_rules_alone_leave_a_read_entry_untouched(): void
    {
        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo'],
        );
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    'cn',
                )->forWrite(),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertSame(
            $entry,
            $result,
        );
    }

    public function test_an_undecidable_subject_on_a_deny_naming_the_attribute_still_withholds_it(): void
    {
        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo', 'sn' => 'bar'],
        );
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::deny(
                    new UndecidableSubjectMatcher(),
                    new AnyTargetMatcher(),
                    'cn',
                )->forRead(),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertNotNull($result);
        self::assertNull($result->get('cn'));
        self::assertNotNull($result->get('sn'));
    }

    public function test_a_read_scope_hides_an_entry_when_search_is_denied_on_its_dn(): void
    {
        $entry = Entry::create(
            'dc=foo,dc=bar',
            ['cn' => 'foo'],
        );

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    OperationType::Search,
                ),
            ],
        ));

        $result = self::readableOrNull(
            $subject,
            $this->bindToken,
            $entry,
        );

        self::assertNull($result);
    }

    public function test_entry_is_visible_when_search_is_allowed_without_stripping_attributes(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow(new AnySubjectMatcher())],
            attributes: [
                AttributeRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    'userPassword',
                )->forRead(),
            ],
        ));

        self::assertTrue($subject->isEntryVisible(
            $this->bindToken,
            Entry::create('dc=foo,dc=bar', ['cn' => 'foo']),
        ));
    }

    public function test_entry_is_not_visible_when_search_is_denied_on_entry_dn(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    OperationType::Search,
                ),
            ],
        ));

        self::assertFalse($subject->isEntryVisible(
            $this->bindToken,
            Entry::create('dc=foo,dc=bar', ['cn' => 'foo']),
        ));
    }

    public function test_authorize_attribute_write_throws_when_no_rule_allows_it(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty());

        $subject->authorizeAttribute(
            $this->bindToken,
            $this->dn,
            'userPassword',
            AttributeAccess::Write,
        );
    }

    public function test_a_deny_rule_governs_the_same_attribute_named_with_an_option(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(attributes: [
            AttributeRule::deny(
                new AnySubjectMatcher(),
                new AnyTargetMatcher(),
                'userPassword',
            )->forRead(),
        ]));

        $subject->authorizeAttribute(
            $this->bindToken,
            $this->dn,
            'userPassword;binary',
            AttributeAccess::Read,
        );
    }

    public function test_an_allow_rule_governs_the_same_attribute_named_with_an_option(): void
    {
        $this->expectNotToPerformAssertions();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(attributes: [
            AttributeRule::allow(
                new AnySubjectMatcher(),
                new AnyTargetMatcher(),
                'userPassword',
            )->forWrite(),
        ]));

        $subject->authorizeAttribute(
            $this->bindToken,
            $this->dn,
            'userPassword;x',
            AttributeAccess::Write,
        );
    }

    #[DataProvider('writeAccessProvider')]
    public function test_a_write_rule_decides_an_add_and_a_modify(AttributeAccess $access): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(attributes: [
            AttributeRule::deny(
                new AnySubjectMatcher(),
                new AnyTargetMatcher(),
                'cn',
            )->forWrite(),
            AttributeRule::allow(
                new AnySubjectMatcher(),
                new AnyTargetMatcher(),
            )->forWrite(),
        ]));

        $subject->authorizeAttribute(
            $this->bindToken,
            $this->dn,
            'sn',
            $access,
        );

        $this->expectException(AccessDeniedException::class);

        $subject->authorizeAttribute(
            $this->bindToken,
            $this->dn,
            'cn',
            $access,
        );
    }

    /**
     * @return iterable<string, array{AttributeAccess}>
     */
    public static function writeAccessProvider(): iterable
    {
        yield 'add' => [AttributeAccess::Add];
        yield 'modify' => [AttributeAccess::Modify];
    }

    public function test_an_option_does_not_widen_a_rule_to_a_different_attribute(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(attributes: [
            AttributeRule::allow(
                new AnySubjectMatcher(),
                new AnyTargetMatcher(),
                'userPassword',
            )->forWrite(),
        ]));

        $subject->authorizeAttribute(
            $this->bindToken,
            $this->dn,
            'userPasswordHistory',
            AttributeAccess::Write,
        );
    }

    public function test_authorize_attribute_read_does_not_throw_when_no_rule_matches(): void
    {
        $this->expectNotToPerformAssertions();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty());

        $subject->authorizeAttribute(
            $this->bindToken,
            $this->dn,
            'cn',
            AttributeAccess::Read,
        );
    }

    public function test_authorize_attribute_access_throws_when_deny_rule_matches(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            attributes: [
                AttributeRule::deny(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    'userPassword',
                ),
            ],
        ));

        $subject->authorizeAttribute(
            $this->bindToken,
            $this->dn,
            'userPassword',
            AttributeAccess::Write,
        );
    }

    public function test_authorize_control_denies_by_default(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty());

        $subject->authorizeControl(
            $this->bindToken,
            $this->dn,
            Control::OID_RELAX_RULES,
        );
    }

    public function test_authorize_control_allows_when_control_rule_grants_the_oid(): void
    {
        $this->expectNotToPerformAssertions();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_RELAX_RULES,
                ),
            ],
        ));

        $subject->authorizeControl(
            $this->bindToken,
            $this->dn,
            Control::OID_RELAX_RULES,
        );
    }

    public function test_authorize_control_denies_when_rule_grants_a_different_oid(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_SUBTREE_DELETE,
                ),
            ],
        ));

        $subject->authorizeControl(
            $this->bindToken,
            $this->dn,
            Control::OID_RELAX_RULES,
        );
    }

    public function test_authorize_control_denies_when_deny_rule_matches(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::deny(new AnySubjectMatcher()),
            ],
        ));

        $subject->authorizeControl(
            $this->bindToken,
            $this->dn,
            Control::OID_RELAX_RULES,
        );
    }

    public function test_set_backend_propagates_to_backend_aware_subjects(): void
    {
        $mockBackend = $this->createMock(ReadBackendInterface::class);

        /** @var SubjectMatcherInterface&BackendAwareInterface&MockObject $mockBackendAwareSubject */
        $mockBackendAwareSubject = $this->createMockForIntersectionOfInterfaces([
            SubjectMatcherInterface::class,
            BackendAwareInterface::class,
        ]);

        $mockBackendAwareSubject
            ->expects(self::once())
            ->method('setBackend')
            ->with($mockBackend);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [OperationRule::allow($mockBackendAwareSubject)],
        ));

        $subject->setBackend($mockBackend);
    }

    /**
     * Without this a group grant silently never matches, since membership cannot be resolved.
     */
    public function test_set_backend_propagates_to_confidential_rule_subjects(): void
    {
        $mockBackend = $this->createMock(ReadBackendInterface::class);

        /** @var SubjectMatcherInterface&BackendAwareInterface&MockObject $mockBackendAwareSubject */
        $mockBackendAwareSubject = $this->createMockForIntersectionOfInterfaces([
            SubjectMatcherInterface::class,
            BackendAwareInterface::class,
        ]);

        $mockBackendAwareSubject
            ->expects(self::once())
            ->method('setBackend')
            ->with($mockBackend);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            confidential: [ConfidentialAccessRule::allowAny($mockBackendAwareSubject)],
        ));

        $subject->setBackend($mockBackend);
    }

    public function test_set_backend_propagates_to_relocation_rule_subjects(): void
    {
        $mockBackend = $this->createMock(ReadBackendInterface::class);

        /** @var SubjectMatcherInterface&BackendAwareInterface&MockObject $mockBackendAwareSubject */
        $mockBackendAwareSubject = $this->createMockForIntersectionOfInterfaces([
            SubjectMatcherInterface::class,
            BackendAwareInterface::class,
        ]);

        $mockBackendAwareSubject
            ->expects(self::once())
            ->method('setBackend')
            ->with($mockBackend);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            relocations: [RelocationRule::allow($mockBackendAwareSubject)],
        ));

        $subject->setBackend($mockBackend);
    }

    public function test_set_backend_reaches_a_recorded_administrator_no_rule_names(): void
    {
        $mockBackend = $this->createMock(ReadBackendInterface::class);

        /** @var SubjectMatcherInterface&BackendAwareInterface&MockObject $mockBackendAwareSubject */
        $mockBackendAwareSubject = $this->createMockForIntersectionOfInterfaces([
            SubjectMatcherInterface::class,
            BackendAwareInterface::class,
        ]);

        $mockBackendAwareSubject
            ->expects(self::once())
            ->method('setBackend')
            ->with($mockBackend);

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty()
            ->replaceAdministrators($mockBackendAwareSubject));

        $subject->setBackend($mockBackend);
    }

    public function test_the_administrators_are_those_its_rules_recorded(): void
    {
        $administrators = new AnySubjectMatcher();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty()->replaceAdministrators($administrators));

        self::assertSame(
            [$administrators],
            $subject->administrators(),
        );
    }

    public function test_confidential_access_is_denied_when_no_rule_grants_it(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty());

        self::assertFalse($subject->hasConfidentialAccess(
            $this->bindToken,
            'userPassword',
        ));
    }

    public function test_confidential_access_is_granted_by_a_rule_naming_the_attribute(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            confidential: [
                ConfidentialAccessRule::allow(
                    new AnySubjectMatcher(),
                    'userPassword',
                ),
            ],
        ));

        self::assertTrue($subject->hasConfidentialAccess(
            $this->bindToken,
            'userPassword',
        ));
    }

    public function test_an_attribute_is_filterable_when_no_rule_denies_it(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty());

        self::assertTrue($subject->mayFilterOnAttribute(
            $this->bindToken,
            'telephoneNumber',
        ));
    }

    public function test_a_filter_deny_naming_the_attribute_refuses_it(): void
    {
        $subject = new RuleBasedAccessControl($this->rulesDenyingFilterOn('telephoneNumber'));

        self::assertFalse($subject->mayFilterOnAttribute(
            $this->bindToken,
            'telephoneNumber',
        ));
    }

    public function test_a_filter_deny_leaves_every_other_attribute_alone(): void
    {
        $subject = new RuleBasedAccessControl($this->rulesDenyingFilterOn('telephoneNumber'));

        self::assertTrue($subject->mayFilterOnAttribute(
            $this->bindToken,
            'sn',
        ));
    }

    public function test_a_filter_deny_naming_nothing_refuses_every_attribute(): void
    {
        $subject = new RuleBasedAccessControl($this->rulesDenyingFilterOn());

        self::assertFalse($subject->mayFilterOnAttribute(
            $this->bindToken,
            'sn',
        ));
    }

    /**
     * Unlike the grant-style questions, which consider only authenticated identities.
     */
    public function test_a_filter_deny_binds_an_anonymous_identity_too(): void
    {
        $subject = new RuleBasedAccessControl($this->rulesDenyingFilterOn('telephoneNumber'));

        self::assertFalse($subject->mayFilterOnAttribute(
            new AnonToken(),
            'telephoneNumber',
        ));
    }

    public function test_an_allow_ahead_of_a_deny_keeps_the_attribute_filterable(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            filters: [
                FilterAccessRule::allow(
                    new AnySubjectMatcher(),
                    'telephoneNumber',
                ),
                FilterAccessRule::deny(
                    new AnySubjectMatcher(),
                    'telephoneNumber',
                ),
            ],
        ));

        self::assertTrue($subject->mayFilterOnAttribute(
            $this->bindToken,
            'telephoneNumber',
        ));
    }

    public function test_a_filter_deny_governs_the_attribute_however_it_is_spelled(): void
    {
        $subject = new RuleBasedAccessControl($this->rulesDenyingFilterOn('TelephoneNumber'));

        self::assertFalse($subject->mayFilterOnAttribute(
            $this->bindToken,
            'telephonenumber',
        ));
    }

    public function test_a_deny_still_applies_when_its_subject_cannot_be_decided(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::deny(
                    new UndecidableSubjectMatcher(),
                    new AnyTargetMatcher(),
                    OperationType::Search,
                ),
                OperationRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    OperationType::Search,
                ),
            ],
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject->authorizeOperation(
            OperationType::Search,
            $this->bindToken,
            new Dn('cn=bob,dc=foo,dc=bar'),
        );
    }

    public function test_an_allow_does_not_apply_when_its_subject_cannot_be_decided(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            operations: [
                OperationRule::allow(
                    new UndecidableSubjectMatcher(),
                    new AnyTargetMatcher(),
                    OperationType::Search,
                ),
            ],
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject->authorizeOperation(
            OperationType::Search,
            $this->bindToken,
            new Dn('cn=bob,dc=foo,dc=bar'),
        );
    }

    public function test_a_control_is_not_usable_by_everyone_via_a_self_subject(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            controls: [
                ControlRule::allow(
                    new SelfSubjectMatcher(),
                    new AnyTargetMatcher(),
                    Control::OID_PROXY_AUTHORIZATION,
                ),
            ],
        ));

        self::assertFalse($subject->mayUseControl(
            $this->bindToken,
            Control::OID_PROXY_AUTHORIZATION,
        ));
    }

    public function test_confidential_access_matches_the_attribute_regardless_of_case(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            confidential: [
                ConfidentialAccessRule::allow(
                    new AnySubjectMatcher(),
                    'userpassword',
                ),
            ],
        ));

        self::assertTrue($subject->hasConfidentialAccess(
            $this->bindToken,
            'userPassword',
        ));
    }

    public function test_confidential_access_does_not_extend_to_an_attribute_the_rule_omits(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            confidential: [
                ConfidentialAccessRule::allow(
                    new AnySubjectMatcher(),
                    'employeeNumber',
                ),
            ],
        ));

        self::assertFalse($subject->hasConfidentialAccess(
            $this->bindToken,
            'userPassword',
        ));
    }

    public function test_confidential_access_granted_to_any_attribute_covers_every_one(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            confidential: [ConfidentialAccessRule::allowAny(new AnySubjectMatcher())],
        ));

        self::assertTrue($subject->hasConfidentialAccess(
            $this->bindToken,
            'userPassword',
        ));
    }

    public function test_confidential_access_takes_the_first_matching_rule(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            confidential: [
                ConfidentialAccessRule::deny(new AnySubjectMatcher()),
                ConfidentialAccessRule::allowAny(new AnySubjectMatcher()),
            ],
        ));

        self::assertFalse($subject->hasConfidentialAccess(
            $this->bindToken,
            'userPassword',
        ));
    }

    public function test_confidential_access_is_denied_for_an_unauthenticated_token(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            confidential: [ConfidentialAccessRule::allowAny(new AnySubjectMatcher())],
        ));

        self::assertFalse($subject->hasConfidentialAccess(
            new AnonToken(),
            'userPassword',
        ));
    }

    public function test_relocation_is_denied_when_no_rule_matches(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty());

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject->authorizeRelocation(
            $this->bindToken,
            $this->dn,
            RelocationAccess::Out,
        );
    }

    public function test_relocation_is_allowed_by_a_matching_rule(): void
    {
        $this->expectNotToPerformAssertions();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            relocations: [RelocationRule::allow(new AnySubjectMatcher())],
        ));

        $subject->authorizeRelocation(
            $this->bindToken,
            $this->dn,
            RelocationAccess::Out,
        );
    }

    public function test_relocation_rules_apply_only_to_their_own_direction(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            relocations: [
                RelocationRule::allow(
                    new AnySubjectMatcher(),
                    new AnyTargetMatcher(),
                    RelocationAccess::In,
                ),
            ],
        ));

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject->authorizeRelocation(
            $this->bindToken,
            $this->dn,
            RelocationAccess::Out,
        );
    }

    public function test_a_relocation_rule_for_both_directions_answers_either(): void
    {
        $this->expectNotToPerformAssertions();

        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            relocations: [RelocationRule::allow(new AnySubjectMatcher())],
        ));

        $subject->authorizeRelocation(
            $this->bindToken,
            $this->dn,
            RelocationAccess::Out,
        );
        $subject->authorizeRelocation(
            $this->bindToken,
            $this->dn,
            RelocationAccess::In,
        );
    }

    public function test_the_first_matching_relocation_rule_wins(): void
    {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            relocations: [
                RelocationRule::deny(new AnySubjectMatcher()),
                RelocationRule::allow(new AnySubjectMatcher()),
            ],
        ));

        self::expectException(OperationException::class);
        self::expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $subject->authorizeRelocation(
            $this->bindToken,
            $this->dn,
            RelocationAccess::Out,
        );
    }

    /**
     * @param list<string> $changed
     */
    #[DataProvider('modifyProvider')]
    public function test_the_first_rule_covering_an_attribute_a_modify_changes_decides_it(
        AttributeModifyRule $first,
        OperationRule $second,
        array $changed,
        bool $isAllowed,
    ): void {
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(operations: [$first, $second]));

        self::assertSame(
            $isAllowed,
            $this->mayModify(
                $subject,
                $changed,
            ),
        );
    }

    /**
     * @return iterable<string, array{AttributeModifyRule, OperationRule, list<string>, bool}>
     */
    public static function modifyProvider(): iterable
    {
        $denyTitle = AttributeModifyRule::deny(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            'title',
        );
        $undecidable = AttributeModifyRule::deny(
            new UndecidableSubjectMatcher(),
            new AnyTargetMatcher(),
            'title',
        );
        $allowTitle = AttributeModifyRule::allow(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            'title',
        );
        $allowModify = OperationRule::allow(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            OperationType::Modify,
        );
        $denyModify = OperationRule::deny(
            new AnySubjectMatcher(),
            new AnyTargetMatcher(),
            OperationType::Modify,
        );

        yield 'an attribute denied ahead of an allow of the operation' => [
            $denyTitle,
            $allowModify,
            ['description', 'title'],
            false,
        ];
        yield 'an attribute the deny does not name' => [
            $denyTitle,
            $allowModify,
            ['description'],
            true,
        ];
        yield 'an attribute allowed ahead of a deny of the operation' => [
            $allowTitle,
            $denyModify,
            ['title'],
            true,
        ];
        yield 'an attribute the allow leaves to the deny' => [
            $allowTitle,
            $denyModify,
            ['title', 'sn'],
            false,
        ];
        yield 'an attribute denied to a subject that cannot be decided' => [
            $undecidable,
            $allowModify,
            ['title'],
            false,
        ];
        yield 'an attribute a deny for such a subject does not name' => [
            $undecidable,
            $allowModify,
            ['description'],
            true,
        ];
    }

    /**
     * @param Closure(RuleBasedAccessControl, TokenInterface, Dn): void $request
     */
    #[DataProvider('refusedRequestProvider')]
    public function test_a_refusal_names_the_rule_that_denied_it(
        AclRuleInterface $deny,
        Closure $request,
    ): void {
        self::assertSame(
            'the deny',
            $this->ruleRefusing(
                AclRules::fromEmpty()->prepend(
                    $deny->named('the deny'),
                    OperationRule::allow(new AnySubjectMatcher())->named('a later rule'),
                ),
                $request,
            ),
        );
    }

    /**
     * @param Closure(RuleBasedAccessControl, TokenInterface, Dn): void $request
     */
    #[DataProvider('refusedRequestProvider')]
    public function test_a_refusal_by_a_rule_without_a_name_reports_none(
        AclRuleInterface $deny,
        Closure $request,
    ): void {
        self::assertNull($this->ruleRefusing(
            AclRules::fromEmpty()->prepend($deny),
            $request,
        ));
    }

    /**
     * @param Closure(RuleBasedAccessControl, TokenInterface, Dn): void $request
     */
    #[DataProvider('refusedRequestProvider')]
    public function test_a_refusal_no_rule_decided_says_that_none_did(
        AclRuleInterface $deny,
        Closure $request,
    ): void {
        self::assertSame(
            'built-in:no-rule',
            $this->ruleRefusing(
                AclRules::fromEmpty(),
                $request,
            ),
        );
    }

    public function test_a_modify_with_an_attribute_no_rule_covers_says_that_none_did(): void
    {
        self::assertSame(
            'built-in:no-rule',
            $this->ruleRefusing(
                AclRules::fromEmpty(operations: [
                    AttributeModifyRule::allow(
                        new AnySubjectMatcher(),
                        new AnyTargetMatcher(),
                        'mail',
                    )->named('mail only'),
                ]),
                static fn(
                    RuleBasedAccessControl $subject,
                    TokenInterface $token,
                    Dn $dn,
                ) => $subject->authorizeModify(
                    $token,
                    $dn,
                    ['mail', 'title'],
                ),
            ),
        );
    }

    public function test_an_attribute_read_a_rule_denies_names_that_rule(): void
    {
        self::assertSame(
            'no mail',
            $this->ruleRefusing(
                AclRules::fromEmpty(attributes: [
                    AttributeRule::deny(
                        new AnySubjectMatcher(),
                        new AnyTargetMatcher(),
                        'mail',
                    )->named('no mail'),
                ]),
                static fn(
                    RuleBasedAccessControl $subject,
                    TokenInterface $token,
                    Dn $dn,
                ) => $subject->authorizeAttribute(
                    $token,
                    $dn,
                    'mail',
                    AttributeAccess::Read,
                ),
            ),
        );
    }

    #[DataProvider('entrylessRightProvider')]
    public function test_the_rule_behind_a_right_asked_for_without_an_entry_is_named(
        AclRuleInterface $deny,
        EntrylessRight $right,
        string $name,
    ): void {
        $named = new RuleBasedAccessControl(AclRules::fromEmpty()->prepend($deny->named('the deny')));
        $none = new RuleBasedAccessControl(AclRules::fromEmpty());

        self::assertSame(
            ['the deny', 'built-in:no-rule'],
            [
                $named->ruleBehind(
                    $right,
                    $this->bindToken,
                    $name,
                ),
                $none->ruleBehind(
                    $right,
                    $this->bindToken,
                    $name,
                ),
            ],
        );
    }

    public function test_a_rule_that_grants_a_right_is_never_named_as_refusing_it(): void
    {
        $failingOnce = $this->createMock(SubjectMatcherInterface::class);
        $failingOnce
            ->method('matches')
            ->willReturnOnConsecutiveCalls(
                $this->throwException(new SubjectEvaluationException('unread')),
                true,
            );
        $subject = new RuleBasedAccessControl(AclRules::fromEmpty(
            confidential: [
                ConfidentialAccessRule::allow(
                    $failingOnce,
                    'userPassword',
                )->named('the grant'),
            ],
        ));

        self::assertSame(
            [false, null],
            [
                $subject->hasConfidentialAccess(
                    $this->bindToken,
                    'userPassword',
                ),
                $subject->ruleBehind(
                    EntrylessRight::ReadConfidential,
                    $this->bindToken,
                    'userPassword',
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{AclRuleInterface, EntrylessRight, string}>
     */
    public static function entrylessRightProvider(): iterable
    {
        yield 'a control' => [
            ControlRule::deny(
                new AnySubjectMatcher(),
                new AnyTargetMatcher(),
                Control::OID_PROXY_AUTHORIZATION,
            ),
            EntrylessRight::Control,
            Control::OID_PROXY_AUTHORIZATION,
        ];
        yield 'a confidential attribute' => [
            ConfidentialAccessRule::deny(
                new AnySubjectMatcher(),
                'userPassword',
            ),
            EntrylessRight::ReadConfidential,
            'userPassword',
        ];
        yield 'a filter' => [
            FilterAccessRule::deny(
                new AnySubjectMatcher(),
                'mail',
            ),
            EntrylessRight::Filter,
            'mail',
        ];
    }

    /**
     * @return iterable<string, array{AclRuleInterface, Closure(RuleBasedAccessControl, TokenInterface, Dn): void}>
     */
    public static function refusedRequestProvider(): iterable
    {
        yield 'an operation' => [
            OperationRule::deny(new AnySubjectMatcher()),
            static fn(
                RuleBasedAccessControl $subject,
                TokenInterface $token,
                Dn $dn,
            ) => $subject->authorizeOperation(
                OperationType::Delete,
                $token,
                $dn,
            ),
        ];
        yield 'a modify' => [
            AttributeModifyRule::deny(
                new AnySubjectMatcher(),
                new AnyTargetMatcher(),
                'title',
            ),
            static fn(
                RuleBasedAccessControl $subject,
                TokenInterface $token,
                Dn $dn,
            ) => $subject->authorizeModify(
                $token,
                $dn,
                ['title'],
            ),
        ];
        yield 'an attribute write' => [
            AttributeRule::deny(new AnySubjectMatcher()),
            static fn(
                RuleBasedAccessControl $subject,
                TokenInterface $token,
                Dn $dn,
            ) => $subject->authorizeAttribute(
                $token,
                $dn,
                'title',
                AttributeAccess::Write,
            ),
        ];
        yield 'a control' => [
            ControlRule::deny(new AnySubjectMatcher()),
            static fn(
                RuleBasedAccessControl $subject,
                TokenInterface $token,
                Dn $dn,
            ) => $subject->authorizeControl(
                $token,
                $dn,
                Control::OID_RELAX_RULES,
            ),
        ];
        yield 'an extended operation' => [
            ExtendedOperationRule::deny(new AnySubjectMatcher()),
            static fn(
                RuleBasedAccessControl $subject,
                TokenInterface $token,
                Dn $dn,
            ) => $subject->authorizeExtendedOperation(
                $token,
                '1.2.3.4',
            ),
        ];
        yield 'a move' => [
            RelocationRule::deny(new AnySubjectMatcher()),
            static fn(
                RuleBasedAccessControl $subject,
                TokenInterface $token,
                Dn $dn,
            ) => $subject->authorizeRelocation(
                $token,
                $dn,
                RelocationAccess::Out,
            ),
        ];
    }

    /**
     * @param Closure(RuleBasedAccessControl, TokenInterface, Dn): void $request
     */
    private function ruleRefusing(
        AclRules $rules,
        Closure $request,
    ): ?string {
        try {
            $request(
                new RuleBasedAccessControl($rules),
                $this->bindToken,
                $this->dn,
            );
        } catch (OperationException $e) {
            self::assertSame(
                'Access denied.',
                $e->getMessage(),
            );

            return AccessDeniedException::ruleBehind($e);
        }

        self::fail('The request should have been refused.');
    }

    /**
     * @param list<string> $changed
     */
    private function mayModify(
        RuleBasedAccessControl $subject,
        array $changed,
    ): bool {
        try {
            $subject->authorizeModify(
                $this->bindToken,
                $this->dn,
                $changed,
            );
        } catch (AccessDeniedException) {
            return false;
        }

        return true;
    }

    private static function readableOrNull(
        RuleBasedAccessControl $subject,
        TokenInterface $token,
        Entry $entry,
    ): ?Entry {
        $scope = $subject->readScope($token);

        return $scope->isEntryVisible($entry)
            ? $scope->readable($entry)
            : null;
    }

    private function rulesDenyingFilterOn(string ...$attributes): AclRules
    {
        return AclRules::fromEmpty(
            filters: [
                FilterAccessRule::deny(
                    new AnySubjectMatcher(),
                    ...$attributes,
                ),
            ],
        );
    }
}
