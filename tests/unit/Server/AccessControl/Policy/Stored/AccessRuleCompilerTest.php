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

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Policy\Stored;

use Closure;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\AccessDeniedException;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicyFactory;
use FreeDSx\Ldap\Server\AccessControl\Policy\AclRuleNames;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\Stored\AccessRuleCompiler;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\Effect;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessPreset;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubjectKind;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use FreeDSx\Ldap\Server\Config\Stored\Access\PresetScope;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\AnonToken;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function array_filter;
use function array_values;

final class AccessRuleCompilerTest extends TestCase
{
    use ServerContainerTrait;

    private const PEOPLE = 'ou=people,dc=foo,dc=bar';

    private const HELPDESK = 'cn=helpdesk,dc=foo,dc=bar';

    private const ADMINISTRATOR = 'cn=root,ou=people,dc=foo,dc=bar';

    private const GROUP = 'cn=staff,dc=foo,dc=bar';

    private TokenInterface $token;

    private RuleBasedAccessControl $policy;

    private Dn $person;

    private Dn $outsider;

    private Dn $administrator;

    private AccessSettings $administrators;

    private Schema $schema;

    protected function setUp(): void
    {
        $this->token = BindToken::fromDn(self::HELPDESK);
        $this->person = new Dn('cn=alice,' . self::PEOPLE);
        $this->outsider = new Dn('cn=bob,ou=other,dc=foo,dc=bar');
        $this->administrator = new Dn(self::ADMINISTRATOR);
        $this->administrators = new AccessSettings([self::ADMINISTRATOR]);
        $this->schema = SchemaResource::Core->load();
        $this->serve();
    }

    #[DataProvider('operationRightProvider')]
    public function test_a_right_allows_its_own_operation_on_its_target_and_nothing_else(
        AccessRight $right,
        OperationType $operation,
    ): void {
        $this->serve(self::allow(new AccessScope(
            [$right],
            [AccessTarget::subtree(self::PEOPLE)],
        )));

        self::assertSame(
            [$operation],
            $this->operationsOn($this->person),
        );
        self::assertSame(
            [],
            $this->operationsOn($this->outsider),
        );
    }

    /**
     * @return iterable<string, array{AccessRight, OperationType}>
     */
    public static function operationRightProvider(): iterable
    {
        yield 'search' => [
            AccessRight::Search,
            OperationType::Search,
        ];
        yield 'compare' => [
            AccessRight::Compare,
            OperationType::Compare,
        ];
        yield 'delete' => [
            AccessRight::Delete,
            OperationType::Delete,
        ];
        yield 'rename' => [
            AccessRight::Rename,
            OperationType::ModifyDn,
        ];
    }

    public function test_an_entry_target_does_not_reach_the_entries_beneath_it(): void
    {
        $this->serve(self::allow(new AccessScope(
            [AccessRight::Delete],
            [AccessTarget::entry(self::PEOPLE)],
        )));

        self::assertSame(
            [OperationType::Delete],
            $this->operationsOn(new Dn(self::PEOPLE)),
        );
        self::assertSame(
            [],
            $this->operationsOn($this->person),
        );
    }

    public function test_modify_reaches_only_the_attributes_named_however_they_are_spelled(): void
    {
        $this->serve(self::allow(self::people(
            AccessRight::Modify,
            'commonName',
        )));

        self::assertTrue($this->mayModify('CN'));
        self::assertFalse($this->mayModify('sn'));
        self::assertFalse($this->mayAdd('cn'));
    }

    public function test_add_allows_the_operation_and_only_the_attributes_named(): void
    {
        $this->serve(self::allow(self::people(
            AccessRight::Add,
            'cn',
        )));

        self::assertSame(
            [OperationType::Add],
            $this->operationsOn($this->person),
        );
        self::assertTrue($this->mayAdd('cn'));
        self::assertFalse($this->mayAdd('sn'));
        self::assertFalse($this->mayModify('cn'));
    }

    public function test_a_deny_of_adding_an_attribute_leaves_entries_without_it_to_be_added(): void
    {
        $this->serve(
            self::deny(self::people(
                AccessRight::Add,
                'mail',
            )),
            self::allow(self::people(
                AccessRight::Add,
                AccessScope::EVERY_ATTRIBUTE,
            )),
        );

        self::assertSame(
            [OperationType::Add],
            $this->operationsOn($this->person),
        );
        self::assertTrue($this->mayAdd('cn'));
        self::assertFalse($this->mayAdd('mail'));
    }

    public function test_a_deny_of_adding_every_attribute_denies_the_operation(): void
    {
        $everyAttribute = self::people(
            AccessRight::Add,
            AccessScope::EVERY_ATTRIBUTE,
        );
        $this->serve(
            self::deny($everyAttribute),
            self::allow($everyAttribute),
        );

        self::assertSame(
            [],
            $this->operationsOn($this->person),
        );
    }

    public function test_a_deny_of_modifying_an_attribute_stops_every_operation_writing_it(): void
    {
        $this->serve(
            self::deny(self::people(
                AccessRight::Modify,
                'cn',
            )),
            self::allow(self::people(
                AccessRight::Modify,
                AccessScope::EVERY_ATTRIBUTE,
            )),
        );

        self::assertFalse($this->mayModify('cn'));
        self::assertTrue($this->mayModify('sn'));
        self::assertFalse($this->mayWrite(
            'cn',
            AttributeAccess::Modify,
        ));
    }

    #[DataProvider('passwordDenyProvider')]
    public function test_a_deny_of_modifying_the_password_reaches_ones_own(
        string $attribute,
    ): void {
        $this->person = new Dn(self::HELPDESK);
        $this->serveWithBuiltIn(self::deny(new AccessScope(
            [AccessRight::Modify],
            [AccessTarget::everyEntry()],
            [$attribute],
        )));

        self::assertFalse($this->mayModify('userPassword'));
        self::assertFalse($this->mayWrite(
            'userPassword',
            AttributeAccess::Modify,
        ));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function passwordDenyProvider(): iterable
    {
        yield 'by name' => ['userPassword'];
        yield 'with every attribute' => [AccessScope::EVERY_ATTRIBUTE];
    }

    public function test_a_read_deny_in_a_subtree_withholds_the_attribute_there_and_leaves_filtering_alone(): void
    {
        $this->serve(self::deny(self::people(
            AccessRight::Read,
            'mail',
        )));

        self::assertSame(
            ['cn'],
            $this->readableOn($this->person),
        );
        self::assertSame(
            ['cn', 'mail'],
            $this->readableOn($this->outsider),
        );
        self::assertTrue($this->mayFilterOn('mail'));
    }

    public function test_a_read_deny_on_every_entry_denies_filtering_too(): void
    {
        $this->serve(self::deny(new AccessScope(
            [AccessRight::Read],
            [AccessTarget::everyEntry()],
            ['mail'],
        )));

        self::assertFalse($this->mayFilterOn('mail'));
        self::assertTrue($this->mayFilterOn('cn'));
    }

    public function test_a_read_allow_on_every_entry_allows_filtering_ahead_of_a_later_deny(): void
    {
        $mail = new AccessScope(
            [AccessRight::Read],
            [AccessTarget::everyEntry()],
            ['mail'],
        );
        $this->serve(
            self::allow($mail),
            self::deny($mail),
        );

        self::assertTrue($this->mayRead('mail'));
        self::assertTrue($this->mayFilterOn('mail'));
    }

    public function test_a_read_deny_of_an_identitys_own_entry_leaves_filtering_alone(): void
    {
        $this->serve(self::deny(
            new AccessScope(
                [AccessRight::Read],
                [AccessTarget::everyEntry()],
                ['mail'],
            ),
            AccessSubject::identity(AccessSubjectKind::Self),
        ));

        self::assertSame(
            ['cn'],
            $this->readableOn(new Dn(self::HELPDESK)),
        );
        self::assertTrue($this->mayFilterOn('mail'));
    }

    public function test_an_allow_of_filtering_comes_ahead_of_a_later_deny(): void
    {
        $this->serve(
            self::allow(self::filtering('mail')),
            self::deny(self::filtering(AccessScope::EVERY_ATTRIBUTE)),
        );

        self::assertTrue($this->mayFilterOn('mail'));
        self::assertFalse($this->mayFilterOn('cn'));
    }

    public function test_only_the_confidential_attributes_named_are_read(): void
    {
        $this->serve(self::allow(new AccessScope(
            [AccessRight::ReadConfidential],
            attributes: ['userPassword'],
        )));

        self::assertTrue($this->policy->hasConfidentialAccess(
            $this->token,
            'userPassword',
        ));
        self::assertFalse($this->policy->hasConfidentialAccess(
            $this->token,
            'mail',
        ));
    }

    #[DataProvider('moveRightProvider')]
    public function test_a_move_right_allows_only_its_own_direction(
        AccessRight $right,
        RelocationAccess $allowed,
        RelocationAccess $refused,
    ): void {
        $this->serve(self::allow(new AccessScope(
            [$right],
            [AccessTarget::subtree(self::PEOPLE)],
        )));

        self::assertTrue($this->mayMove($allowed));
        self::assertFalse($this->mayMove($refused));
    }

    /**
     * @return iterable<string, array{AccessRight, RelocationAccess, RelocationAccess}>
     */
    public static function moveRightProvider(): iterable
    {
        yield 'into' => [
            AccessRight::MoveIn,
            RelocationAccess::In,
            RelocationAccess::Out,
        ];
        yield 'out of' => [
            AccessRight::MoveOut,
            RelocationAccess::Out,
            RelocationAccess::In,
        ];
    }

    public function test_a_control_is_allowed_only_on_the_target(): void
    {
        $this->serve(self::allow(new AccessScope(
            [AccessRight::Control],
            [AccessTarget::subtree(self::PEOPLE)],
            oids: [Control::OID_SUBTREE_DELETE],
        )));
        $mayUseOn = fn(Dn $dn): bool => self::isAllowed(
            fn() => $this->policy->authorizeControl(
                $this->token,
                $dn,
                Control::OID_SUBTREE_DELETE,
            ),
        );

        self::assertTrue($mayUseOn($this->person));
        self::assertFalse($mayUseOn($this->outsider));
    }

    public function test_only_the_extended_operation_named_is_allowed(): void
    {
        $this->serve(self::allow(new AccessScope(
            [AccessRight::Extended],
            oids: [ExtendedRequest::OID_PPOLICY_STATE_FORWARD],
        )));
        $mayUse = fn(string $oid): bool => self::isAllowed(
            fn() => $this->policy->authorizeExtendedOperation(
                $this->token,
                $oid,
            ),
        );

        self::assertTrue($mayUse(ExtendedRequest::OID_PPOLICY_STATE_FORWARD));
        self::assertFalse($mayUse(ExtendedRequest::OID_CANCEL));
    }

    #[DataProvider('protectedAttributeProvider')]
    public function test_an_allow_of_every_attribute_does_not_reach_a_protected_one(string $attribute): void
    {
        $everyEntry = [AccessTarget::everyEntry()];
        $this->serve(
            self::allow(new AccessScope(
                [AccessRight::Add, AccessRight::Modify, AccessRight::Read],
                $everyEntry,
                [AccessScope::EVERY_ATTRIBUTE],
            )),
            self::allow(self::filtering(AccessScope::EVERY_ATTRIBUTE)),
            self::deny(new AccessScope(
                [AccessRight::Read],
                $everyEntry,
                [$attribute],
            )),
        );

        self::assertTrue($this->mayModify('cn'));
        self::assertFalse($this->mayModify($attribute));
        self::assertFalse($this->mayAdd($attribute));
        self::assertFalse($this->mayFilterOn($attribute));
        self::assertFalse($this->mayRead($attribute));
        self::assertFalse($this->mayWrite(
            $attribute,
            AttributeAccess::Modify,
        ));
    }

    public function test_an_allow_of_every_attribute_does_not_reach_the_password_under_the_name_a_schema_gives_it(): void
    {
        $this->schema->addAttributeType(new AttributeType(
            '2.5.4.35',
            ['password', 'userPassword'],
        ));
        $this->serve(self::allow(self::people(
            AccessRight::Modify,
            AccessScope::EVERY_ATTRIBUTE,
        )));

        self::assertTrue($this->mayModify('cn'));
        self::assertFalse($this->mayModify('password'));
    }

    public function test_rights_taking_no_attributes_share_a_rule_with_every_attribute(): void
    {
        $this->serve(self::allow(new AccessScope(
            [AccessRight::Search, AccessRight::Modify, AccessRight::Delete],
            [AccessTarget::subtree(self::PEOPLE)],
            [AccessScope::EVERY_ATTRIBUTE],
        )));

        self::assertEqualsCanonicalizing(
            [OperationType::Search, OperationType::Modify, OperationType::Delete],
            $this->operationsOn($this->person),
        );
    }

    #[DataProvider('protectedAttributeProvider')]
    public function test_naming_a_protected_attribute_beside_every_other_reaches_it(string $attribute): void
    {
        $this->serve(
            self::allow(self::people(
                AccessRight::Modify,
                AccessScope::EVERY_ATTRIBUTE,
                $attribute,
            )),
            self::allow(self::filtering(
                AccessScope::EVERY_ATTRIBUTE,
                $attribute,
            )),
            self::deny(self::filtering($attribute)),
        );

        self::assertTrue($this->mayModify($attribute));
        self::assertTrue($this->mayFilterOn($attribute));
    }

    #[DataProvider('protectedAttributeProvider')]
    public function test_a_deny_of_every_attribute_reaches_a_protected_one(string $attribute): void
    {
        $this->serve(
            self::deny(self::people(
                AccessRight::Modify,
                AccessScope::EVERY_ATTRIBUTE,
            )),
            self::allow(self::people(
                AccessRight::Modify,
                $attribute,
            )),
        );

        self::assertFalse($this->mayModify($attribute));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function protectedAttributeProvider(): iterable
    {
        yield 'the password' => ['userPassword'];
        yield 'the lock' => ['pwdAccountLockedTime'];
        yield 'the policy' => ['freeDSxPasswordPolicy'];
        yield 'the reset flag' => ['pwdReset'];
        yield 'the history' => ['pwdHistory'];
    }

    #[DataProvider('monitorTargetProvider')]
    public function test_the_monitor_entry_is_reached_by_an_allow_only_when_it_is_named(
        AccessTarget $target,
        bool $isReached,
    ): void {
        $this->serve(self::allow(new AccessScope(
            [AccessRight::Search],
            [$target],
        )));

        self::assertSame(
            $isReached ? [OperationType::Search] : [],
            $this->operationsOn(new Dn('cn=monitor')),
        );
    }

    /**
     * @return iterable<string, array{AccessTarget, bool}>
     */
    public static function monitorTargetProvider(): iterable
    {
        yield 'every entry' => [
            AccessTarget::everyEntry(),
            false,
        ];
        yield 'the entry itself' => [
            AccessTarget::entry('cn=monitor'),
            true,
        ];
    }

    public function test_a_password_grant_over_a_subtree_does_not_reach_an_administrators_entry(): void
    {
        $this->serve(self::allow(self::people(
            AccessRight::Modify,
            'userPassword',
            'cn',
        )));

        self::assertTrue($this->mayModify('userPassword'));
        self::assertTrue($this->mayWrite(
            'userPassword',
            AttributeAccess::Modify,
        ));

        $this->person = $this->administrator;
        self::assertFalse($this->mayModify('userPassword'));
        self::assertFalse($this->mayWrite(
            'userPassword',
            AttributeAccess::Modify,
        ));
        self::assertTrue($this->mayModify('cn'));
    }

    public function test_a_password_grant_does_not_reach_an_administrator_named_by_a_group(): void
    {
        $this->administrators = new AccessSettings(administratorGroups: ['cn=admins,dc=foo,dc=bar']);
        $this->serve(self::allow(self::people(
            AccessRight::Modify,
            'userPassword',
        )));
        $this->useDirectoryWithStaffGroup();

        self::assertTrue($this->mayModify('userPassword'));

        $this->person = $this->administrator;
        self::assertFalse($this->mayModify('userPassword'));
    }

    public function test_a_password_grant_naming_an_administrators_entry_reaches_it(): void
    {
        $this->serve(self::allow(new AccessScope(
            [AccessRight::Modify],
            [AccessTarget::entry(self::ADMINISTRATOR)],
            ['userPassword'],
        )));
        $this->person = $this->administrator;

        self::assertTrue($this->mayModify('userPassword'));
        self::assertTrue($this->mayWrite(
            'userPassword',
            AttributeAccess::Modify,
        ));
    }

    #[DataProvider('ownPasswordSubjectProvider')]
    public function test_a_password_grant_to_administrators_or_self_reaches_an_administrators_entry(
        AccessSubjectKind $kind,
    ): void {
        $this->serve(self::allow(
            self::people(
                AccessRight::Modify,
                'userPassword',
            ),
            AccessSubject::identity($kind),
        ));
        $this->token = BindToken::fromDn(self::ADMINISTRATOR);
        $this->person = $this->administrator;

        self::assertTrue($this->mayModify('userPassword'));
        self::assertTrue($this->mayWrite(
            'userPassword',
            AttributeAccess::Modify,
        ));
    }

    /**
     * @return iterable<string, array{AccessSubjectKind}>
     */
    public static function ownPasswordSubjectProvider(): iterable
    {
        yield 'administrators' => [AccessSubjectKind::Administrators];
        yield 'self' => [AccessSubjectKind::Self];
    }

    #[DataProvider('subjectProvider')]
    public function test_a_rule_is_for_its_subject_alone(
        AccessSubject $who,
        TokenInterface $token,
        bool $isTheSubject,
    ): void {
        $this->serve(self::allow(
            self::deleting(),
            $who,
        ));
        $this->token = $token;

        self::assertSame(
            $isTheSubject ? [OperationType::Delete] : [],
            $this->operationsOn($this->administrator),
        );
    }

    /**
     * @return iterable<string, array{AccessSubject, TokenInterface, bool}>
     */
    public static function subjectProvider(): iterable
    {
        $anonymous = new AnonToken();
        $alice = BindToken::fromDn('cn=alice,' . self::PEOPLE);
        $helpdesk = BindToken::fromDn(self::HELPDESK);
        $administrator = BindToken::fromDn(self::ADMINISTRATOR);
        $replica = NodeFixture::token(NodeFixture::entry(
            'edge1',
            NodeRole::ReadOnly,
        ));
        $subjects = [
            'anyone' => [
                AccessSubject::identity(AccessSubjectKind::Anyone),
                $anonymous,
                null,
            ],
            'anonymous' => [
                AccessSubject::identity(AccessSubjectKind::Anonymous),
                $anonymous,
                $alice,
            ],
            'authenticated' => [
                AccessSubject::identity(AccessSubjectKind::Authenticated),
                $alice,
                $anonymous,
            ],
            'self' => [
                AccessSubject::identity(AccessSubjectKind::Self),
                $administrator,
                $alice,
            ],
            'administrators' => [
                AccessSubject::identity(AccessSubjectKind::Administrators),
                $administrator,
                $alice,
            ],
            'replicas' => [
                AccessSubject::identity(AccessSubjectKind::Replicas),
                $replica,
                $alice,
            ],
            'a node' => [
                AccessSubject::node('edge1'),
                $replica,
                $alice,
            ],
            'a user' => [
                AccessSubject::user(self::HELPDESK),
                $helpdesk,
                $alice,
            ],
            'a subtree of users' => [
                AccessSubject::userSubtree(self::PEOPLE),
                $alice,
                $helpdesk,
            ],
        ];

        foreach ($subjects as $name => [$who, $matching, $other]) {
            yield $name => [
                $who,
                $matching,
                true,
            ];

            if ($other !== null) {
                yield 'not ' . $name => [
                    $who,
                    $other,
                    false,
                ];
            }
        }
    }

    #[DataProvider('memberAttributeProvider')]
    public function test_a_group_is_read_by_its_member_attribute(
        AccessSubject $group,
        bool $isMember,
    ): void {
        $this->serve(self::allow(
            self::deleting(),
            $group,
        ));
        $this->useDirectoryWithStaffGroup();

        self::assertSame(
            $isMember ? [OperationType::Delete] : [],
            $this->operationsOn($this->person),
        );
    }

    /**
     * @return iterable<string, array{AccessSubject, bool}>
     */
    public static function memberAttributeProvider(): iterable
    {
        yield 'the attribute holding the members' => [
            AccessSubject::group(
                self::GROUP,
                'uniqueMember',
            ),
            true,
        ];
        yield 'the default one' => [
            AccessSubject::group(self::GROUP),
            false,
        ];
    }

    public function test_a_rule_applies_to_each_of_its_subjects(): void
    {
        $this->serve(self::allow(
            self::deleting(),
            AccessSubject::user('cn=other,dc=foo,dc=bar'),
            AccessSubject::user(self::HELPDESK),
        ));

        self::assertSame(
            [OperationType::Delete],
            $this->operationsOn($this->person),
        );
    }

    public function test_a_denial_names_the_stored_rule_behind_it(): void
    {
        $this->serve(self::deny(new AccessScope(
            [AccessRight::Search],
            [AccessTarget::everyEntry()],
        )));

        try {
            $this->policy->authorizeOperation(
                OperationType::Search,
                $this->token,
                $this->person,
            );
            self::fail('The search was not refused.');
        } catch (AccessDeniedException $e) {
            self::assertSame(
                'a stored rule',
                AccessDeniedException::ruleBehind($e),
            );
        }
    }

    public function test_a_stored_rule_comes_ahead_of_the_built_in_ones(): void
    {
        $this->serveWithBuiltIn(self::deny(new AccessScope(
            [AccessRight::Search],
            [AccessTarget::subtree(self::PEOPLE)],
        )));

        self::assertSame(
            [OperationType::Compare],
            $this->operationsOn($this->person),
        );
        self::assertSame(
            [OperationType::Search, OperationType::Compare],
            $this->operationsOn($this->outsider),
        );
    }

    public function test_an_allow_of_searching_every_entry_is_decided_once_for_a_whole_search(): void
    {
        $this->serve(self::allow(new AccessScope(
            [AccessRight::Search],
            [AccessTarget::everyEntry()],
        )));

        $scope = $this->policy->readScope($this->token);

        self::assertTrue($scope->isEveryEntryVisible());
        self::assertFalse($scope->isEntryVisible(new Entry('cn=monitor')));
    }

    public function test_managing_entries_allows_every_operation_in_the_target_alone(): void
    {
        $this->serve(self::allow(self::presetOnPeople(AccessPreset::ManageEntries)));

        self::assertSame(
            [
                OperationType::Search,
                OperationType::Add,
                OperationType::Modify,
                OperationType::Delete,
                OperationType::ModifyDn,
                OperationType::Compare,
            ],
            $this->operationsOn($this->person),
        );
        self::assertSame(
            [],
            $this->operationsOn($this->outsider),
        );
        self::assertTrue($this->mayModify('mail'));
        self::assertTrue($this->mayAdd('mail'));
        self::assertTrue($this->mayMove(RelocationAccess::In));
        self::assertTrue($this->mayMove(RelocationAccess::Out));
    }

    #[DataProvider('protectedAttributeProvider')]
    public function test_managing_entries_does_not_reach_a_protected_attribute(string $attribute): void
    {
        $this->serve(self::allow(self::presetOnPeople(AccessPreset::ManageEntries)));

        self::assertFalse($this->mayModify($attribute));
        self::assertFalse($this->mayAdd($attribute));
    }

    public function test_managing_every_entry_does_not_reach_the_monitor_entry(): void
    {
        $this->serve(self::allow(new PresetScope(
            [AccessPreset::ManageEntries],
            [AccessTarget::everyEntry()],
        )));

        self::assertSame(
            [],
            $this->operationsOn(new Dn('cn=monitor')),
        );
    }

    public function test_a_password_reset_allows_changing_the_password_and_nothing_else(): void
    {
        $this->serve(self::allow(self::presetOnPeople(AccessPreset::PasswordReset)));

        self::assertSame(
            [true, false, false],
            [
                $this->mayModify('userPassword'),
                $this->mayModify('pwdAccountLockedTime'),
                $this->mayModify('mail'),
            ],
        );

        $this->person = $this->outsider;
        self::assertFalse($this->mayModify('userPassword'));
    }

    public function test_account_status_allows_changing_the_lock_and_seeing_it(): void
    {
        $hidden = ['pwdAccountLockedTime', 'pwdFailureTime'];
        $this->serve(
            self::allow(self::presetOnPeople(AccessPreset::AccountStatus)),
            self::deny(new AccessScope(
                [AccessRight::Read],
                [AccessTarget::everyEntry()],
                $hidden,
            )),
            self::deny(self::filtering(...$hidden)),
        );

        self::assertSame(
            [true, false],
            [
                $this->mayModify('pwdAccountLockedTime'),
                $this->mayModify('userPassword'),
            ],
        );
        self::assertSame(
            [true, false],
            [
                $this->mayRead('pwdAccountLockedTime'),
                $this->mayRead('pwdFailureTime'),
            ],
        );
        self::assertSame(
            [true, false],
            [
                $this->mayFilterOn('pwdAccountLockedTime'),
                $this->mayFilterOn('pwdFailureTime'),
            ],
        );
        self::assertSame(
            [true, false],
            [
                $this->maySeeConfidential('pwdAccountLockedTime'),
                $this->maySeeConfidential('pwdFailureTime'),
            ],
        );
    }

    #[DataProvider('accountPresetProvider')]
    public function test_a_preset_over_accounts_does_not_reach_an_administrators_entry(
        AccessPreset $preset,
        string $attribute,
    ): void {
        $this->serve(self::allow(self::presetOnPeople($preset)));

        self::assertTrue($this->mayModify($attribute));

        $this->person = $this->administrator;
        self::assertFalse($this->mayModify($attribute));
    }

    /**
     * @return iterable<string, array{AccessPreset, string}>
     */
    public static function accountPresetProvider(): iterable
    {
        yield 'the password' => [
            AccessPreset::PasswordReset,
            'userPassword',
        ];
        yield 'the lock' => [
            AccessPreset::AccountStatus,
            'pwdAccountLockedTime',
        ];
    }

    public function test_password_policy_state_access_allows_seeing_every_state_attribute_and_changing_none(): void
    {
        $this->serve(
            self::allow(new PresetScope(
                [AccessPreset::PasswordPolicyStateAccess],
                [AccessTarget::everyEntry()],
            )),
            self::deny(new AccessScope(
                [AccessRight::Read],
                [AccessTarget::everyEntry()],
                ['*'],
            )),
        );

        foreach (PasswordPolicyOid::STATE_ATTRIBUTES as $attribute) {
            self::assertSame(
                [true, true, true, false],
                [
                    $this->mayRead($attribute),
                    $this->mayFilterOn($attribute),
                    $this->maySeeConfidential($attribute),
                    $this->mayModify($attribute),
                ],
                $attribute,
            );
        }

        self::assertFalse($this->maySeeConfidential('userPassword'));
    }

    public function test_presets_of_one_rule_each_allow_their_own(): void
    {
        $this->serve(self::allow(self::presetOnPeople(
            AccessPreset::PasswordReset,
            AccessPreset::AccountStatus,
        )));

        self::assertSame(
            [true, true, false],
            [
                $this->mayModify('userPassword'),
                $this->mayModify('pwdAccountLockedTime'),
                $this->mayModify('mail'),
            ],
        );
    }

    private function serve(StoredAccessRule ...$rules): void
    {
        $access = $this->stored(...$rules);
        $names = new AclRuleNames(
            $this->schema,
            new AttributeTypeSpelling($this->schema),
            $access,
        );
        $compiled = (new AccessRuleCompiler($this->schema))->compile($access->getRules());

        $this->policy = new RuleBasedAccessControl($names->canonicalize(
            AclRules::fromEmpty()->prepend(...$compiled),
        ));
    }

    private function serveWithBuiltIn(StoredAccessRule ...$rules): void
    {
        $this->policy = (new AccessPolicyFactory())->make(
            $this->schema,
            $this->stored(...$rules),
        );
    }

    private function stored(StoredAccessRule ...$rules): AccessSettings
    {
        $inOrder = [];

        foreach (array_values($rules) as $order => $rule) {
            $inOrder[] = new StoredAccessRule(
                $rule->name,
                $order,
                $rule->effect,
                $rule->subjects,
                $rule->scope,
            );
        }

        return $this->administrators->withRules(...$inOrder);
    }

    private function useDirectoryWithStaffGroup(): void
    {
        $this->policy->setBackend($this->backendFor(EntryFixture::inMemoryStorage(
            Entry::fromArray(
                'dc=foo,dc=bar',
                ['objectClass' => ['domain'], 'dc' => ['foo']],
            ),
            Entry::fromArray(
                self::GROUP,
                ['objectClass' => ['groupOfUniqueNames'], 'cn' => ['staff'], 'uniqueMember' => [self::HELPDESK]],
            ),
            Entry::fromArray(
                'cn=admins,dc=foo,dc=bar',
                ['objectClass' => ['groupOfNames'], 'cn' => ['admins'], 'member' => [self::ADMINISTRATOR]],
            ),
        )));
    }

    private static function allow(
        AccessScope|PresetScope $scope,
        AccessSubject ...$subjects,
    ): StoredAccessRule {
        return self::rule(
            Effect::Allow,
            $scope,
            ...$subjects,
        );
    }

    private static function deny(
        AccessScope $scope,
        AccessSubject ...$subjects,
    ): StoredAccessRule {
        return self::rule(
            Effect::Deny,
            $scope,
            ...$subjects,
        );
    }

    private static function rule(
        Effect $effect,
        AccessScope|PresetScope $scope,
        AccessSubject ...$subjects,
    ): StoredAccessRule {
        return new StoredAccessRule(
            'a stored rule',
            10,
            $effect,
            $subjects === []
                ? [AccessSubject::identity(AccessSubjectKind::Authenticated)]
                : array_values($subjects),
            $scope,
        );
    }

    private static function people(
        AccessRight $right,
        string ...$attributes,
    ): AccessScope {
        return new AccessScope(
            [$right],
            [AccessTarget::subtree(self::PEOPLE)],
            array_values($attributes),
        );
    }

    private static function presetOnPeople(AccessPreset ...$presets): PresetScope
    {
        return new PresetScope(
            array_values($presets),
            [AccessTarget::subtree(self::PEOPLE)],
        );
    }

    private static function filtering(string ...$attributes): AccessScope
    {
        return new AccessScope(
            [AccessRight::Filter],
            attributes: array_values($attributes),
        );
    }

    private static function deleting(): AccessScope
    {
        return new AccessScope(
            [AccessRight::Delete],
            [AccessTarget::everyEntry()],
        );
    }

    /**
     * @return list<OperationType>
     */
    private function operationsOn(Dn $dn): array
    {
        return array_values(array_filter(
            OperationType::cases(),
            fn(OperationType $operation): bool => self::isAllowed(
                fn() => $this->policy->authorizeOperation(
                    $operation,
                    $this->token,
                    $dn,
                ),
            ),
        ));
    }

    /**
     * @return list<string>
     */
    private function readableOn(Dn $dn): array
    {
        return array_values(array_filter(
            ['cn', 'mail'],
            fn(string $name): bool => $this->policy->isAttributeReadable(
                $this->token,
                $dn,
                $name,
            ),
        ));
    }

    private function mayRead(string $attribute): bool
    {
        return $this->policy->isAttributeReadable(
            $this->token,
            $this->person,
            strtolower($attribute),
        );
    }

    private function mayFilterOn(string $attribute): bool
    {
        return $this->policy->mayFilterOnAttribute(
            $this->token,
            $attribute,
        );
    }

    private function mayMove(RelocationAccess $direction): bool
    {
        return self::isAllowed(fn() => $this->policy->authorizeRelocation(
            $this->token,
            new Dn(self::PEOPLE),
            $direction,
        ));
    }

    private function maySeeConfidential(string $attribute): bool
    {
        return $this->policy->hasConfidentialAccess(
            $this->token,
            $attribute,
        );
    }

    private function mayModify(string $attribute): bool
    {
        return self::isAllowed(fn() => $this->policy->authorizeModify(
            $this->token,
            $this->person,
            [$attribute],
        ));
    }

    private function mayAdd(string $attribute): bool
    {
        return $this->mayWrite(
            $attribute,
            AttributeAccess::Add,
        );
    }

    private function mayWrite(
        string $attribute,
        AttributeAccess $access,
    ): bool {
        return self::isAllowed(fn() => $this->policy->authorizeAttribute(
            $this->token,
            $this->person,
            $attribute,
            $access,
        ));
    }

    private static function isAllowed(Closure $authorize): bool
    {
        try {
            $authorize();
        } catch (AccessDeniedException) {
            return false;
        }

        return true;
    }
}
