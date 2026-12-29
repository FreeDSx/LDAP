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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\SubjectEvaluationException;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialMemberSets;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyDecision;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyReason;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ReferenceIntegrityInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\ResolvedReferences;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class CredentialPolicyEvaluatorTest extends TestCase
{
    use ServerContainerTrait;

    private const BASE = 'dc=foo,dc=bar';

    private const ALICE = 'cn=alice,ou=people,dc=foo,dc=bar';

    private const BOB = 'cn=bob,ou=people,dc=foo,dc=bar';

    private const CAROL = 'cn=carol,ou=contractors,dc=foo,dc=bar';

    private const GHOST = 'cn=ghost,ou=people,dc=foo,dc=bar';

    private const ADMINS = 'cn=admins,dc=foo,dc=bar';

    private const DB_ADMINS = 'cn=db-admins,dc=foo,dc=bar';

    private const SITE = 'cn=site,dc=foo,dc=bar';

    private const FAR = 'cn=far,dc=foo,dc=bar';

    private const NOT_A_GROUP = 'cn=not-a-group,dc=foo,dc=bar';

    private const ALICE_UUID = '0a1b2c3d-0000-4000-8000-00000000000a';

    private const BOB_UUID = '0a1b2c3d-0000-4000-8000-00000000000b';

    private ReadBackendInterface $backend;

    private InMemoryStorage $storage;

    protected function setUp(): void
    {
        $this->storage = EntryFixture::inMemoryStorage(
            Entry::create(
                self::BASE,
                ['objectClass' => ['domain'], 'dc' => ['foo']],
            ),
            Entry::create(
                'ou=people,dc=foo,dc=bar',
                ['objectClass' => ['organizationalUnit'], 'ou' => ['people']],
            ),
            Entry::create(
                'ou=contractors,dc=foo,dc=bar',
                ['objectClass' => ['organizationalUnit'], 'ou' => ['contractors']],
            ),
            Entry::create(
                self::ALICE,
                ['objectClass' => ['person'], 'cn' => ['alice'], 'sn' => ['alice']],
            ),
            Entry::create(
                self::BOB,
                ['objectClass' => ['person'], 'cn' => ['bob'], 'sn' => ['bob']],
            ),
            Entry::create(
                self::CAROL,
                ['objectClass' => ['person'], 'cn' => ['carol'], 'sn' => ['carol']],
            ),
            Entry::create(
                self::DB_ADMINS,
                ['objectClass' => ['groupOfNames'], 'cn' => ['db-admins'], 'member' => [self::BOB]],
            ),
            Entry::create(
                self::ADMINS,
                ['objectClass' => ['groupOfNames'], 'cn' => ['admins'], 'member' => [self::DB_ADMINS]],
            ),
            Entry::create(
                self::SITE,
                ['objectClass' => ['groupOfNames'], 'cn' => ['site'], 'member' => [self::ALICE]],
            ),
            Entry::create(
                self::FAR,
                ['objectClass' => ['groupOfNames'], 'cn' => ['far']],
            ),
            Entry::create(
                'cn=site-alias,dc=foo,dc=bar',
                [
                    'objectClass' => ['alias', 'extensibleObject'],
                    'cn' => ['site-alias'],
                    'aliasedObjectName' => [self::SITE],
                    'member' => [self::ALICE],
                ],
            ),
        );
        $this->backend = $this->backendFor($this->storage);
    }

    public function test_no_policy_allows_an_account(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $this->decide(self::ALICE),
        );
    }

    #[DataProvider('reservedAccountProvider')]
    public function test_an_account_in_a_reserved_context_is_refused(string $account): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::ReservedContext),
            $this->decide($account),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function reservedAccountProvider(): array
    {
        return [
            'the manager' => ['cn=manager,cn=config'],
            'a registered node' => ['cn=site-a,cn=nodes,cn=shared'],
        ];
    }

    public function test_a_nested_administrator_is_refused_without_a_policy(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::Administrator),
            $this->decide(
                self::BOB,
                administrators: Subject::group(self::ADMINS),
            ),
        );
    }

    public function test_an_administrator_named_by_dn_is_refused(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::Administrator),
            $this->decide(
                self::ALICE,
                administrators: Subject::dn(self::ALICE),
            ),
        );
    }

    public function test_an_administrators_matcher_that_throws_refuses(): void
    {
        $administrators = $this->createMock(SubjectMatcherInterface::class);
        $administrators
            ->method('matches')
            ->willThrowException(new RuntimeException());

        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::AdministratorsUndecided),
            $this->decide(
                self::ALICE,
                administrators: $administrators,
            ),
        );
    }

    public function test_an_access_control_naming_no_administrators_refuses_and_keeps_the_cause(): void
    {
        $subject = $this->evaluator(new ReloadableAccessControl($this->createMock(AccessControlInterface::class)));

        $decision = $this->decideBy(
            $subject,
            self::ALICE,
        );

        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::AdministratorsUndecided),
            $decision,
        );
        self::assertInstanceOf(
            SubjectEvaluationException::class,
            $decision->cause,
        );
    }

    public function test_a_reload_hands_its_administrators_to_the_next_decision(): void
    {
        $accessControl = $this->accessControl(AclRules::fromEmpty());
        $subject = $this->evaluator($accessControl);
        $before = $this->decideBy(
            $subject,
            self::BOB,
        );

        $accessControl->replace(new RuleBasedAccessControl(
            AclRules::fromEmpty()->replaceAdministrators(Subject::group(self::ADMINS)),
        ));

        self::assertSame(
            [CredentialPolicyReason::Allowed, CredentialPolicyReason::Administrator],
            [
                $before->reason,
                $this->decideBy(
                    $subject,
                    self::BOB,
                )->reason,
            ],
        );
    }

    public function test_an_account_held_nowhere_here_is_refused_as_an_administrator_a_later_matcher_names(): void
    {
        $rules = AclRules::fromEmpty()->replaceAdministrators(
            Subject::group(self::ADMINS),
            Subject::dn(self::GHOST),
        );

        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::Administrator),
            $this->decideBy(
                $this->evaluator($this->accessControl($rules)),
                self::GHOST,
            ),
        );
    }

    public function test_an_account_held_nowhere_here_is_refused_when_a_deny_group_applies(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::AccountNotLocal),
            $this->decide(
                self::GHOST,
                new CredentialPolicy(denyGroups: [new Dn(self::ADMINS)]),
            ),
        );
    }

    public function test_an_account_held_nowhere_here_is_refused_when_the_administrators_need_the_directory(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::AccountNotLocal),
            $this->decide(
                self::GHOST,
                administrators: Subject::group(self::ADMINS),
            ),
        );
    }

    public function test_an_account_held_nowhere_here_is_allowed_when_the_token_alone_decides(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $this->decide(
                self::GHOST,
                administrators: Subject::dn(self::ALICE),
            ),
        );
    }

    public function test_an_unusable_policy_refuses_everyone(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::UnusablePolicy,
                NodeEntry::ATTRIBUTE_ALLOW_GROUP,
            ),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(unusable: [NodeEntry::ATTRIBUTE_ALLOW_GROUP]),
            ),
        );
    }

    public function test_an_account_under_a_deny_subtree_is_refused(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::DeniedSubtree,
                NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            ),
            $this->decide(
                self::CAROL,
                new CredentialPolicy(denySubtrees: [new Dn('ou=contractors,dc=foo,dc=bar')]),
            ),
        );
    }

    public function test_a_deny_subtree_naming_the_account_itself_refuses_it(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::DeniedSubtree,
                NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            ),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(denySubtrees: [new Dn(self::ALICE)]),
            ),
        );
    }

    #[DataProvider('unresolvedSubtreeProvider')]
    public function test_a_deny_subtree_inside_the_base_that_does_not_resolve_refuses_everyone(string $subtree): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::UnresolvedDeny,
                NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            ),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(denySubtrees: [new Dn($subtree)]),
            ),
        );
    }

    #[DataProvider('unresolvedSubtreeProvider')]
    public function test_an_allow_subtree_inside_the_base_that_does_not_resolve_admits_nobody(string $subtree): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::NotAllowed),
            $this->decide(
                'cn=ghost,' . $subtree,
                new CredentialPolicy(allowSubtrees: [new Dn($subtree)]),
            ),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unresolvedSubtreeProvider(): array
    {
        return [
            'not held here' => ['ou=renamed,dc=foo,dc=bar'],
            'an alias' => ['cn=site-alias,dc=foo,dc=bar'],
        ];
    }

    public function test_a_deny_subtree_not_held_here_refuses_everyone_under_an_empty_base(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::UnresolvedDeny,
                NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            ),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(denySubtrees: [new Dn('dc=other')]),
                base: '',
            ),
        );
    }

    public function test_an_allow_group_held_here_resolves_under_an_empty_base(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(allowGroups: [new Dn(self::SITE)]),
                base: '',
            ),
        );
    }

    public function test_a_group_at_the_base_resolves(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(allowGroups: [new Dn(self::SITE)]),
                base: self::SITE,
            ),
        );
    }

    public function test_a_deny_subtree_outside_the_base_is_matched_by_containment_alone(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(denySubtrees: [new Dn('dc=other')]),
            ),
        );
    }

    public function test_a_member_of_a_group_nested_in_a_deny_group_is_refused(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::DeniedGroup,
                NodeEntry::ATTRIBUTE_DENY_GROUP,
            ),
            $this->decide(
                self::BOB,
                new CredentialPolicy(denyGroups: [new Dn(self::ADMINS)]),
            ),
        );
    }

    public function test_an_account_named_another_way_is_decided_by_its_primary_names(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::DeniedGroup,
                NodeEntry::ATTRIBUTE_DENY_GROUP,
            ),
            $this->decide(
                'commonName=bob,ou=people,dc=foo,dc=bar',
                new CredentialPolicy(denyGroups: [new Dn(self::DB_ADMINS)]),
            ),
        );
    }

    #[DataProvider('unresolvedGroupProvider')]
    public function test_a_deny_group_that_does_not_resolve_refuses_everyone(string $group): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::UnresolvedDeny,
                NodeEntry::ATTRIBUTE_DENY_GROUP,
            ),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(denyGroups: [new Dn($group)]),
            ),
        );
    }

    #[DataProvider('unresolvedGroupProvider')]
    public function test_an_allow_group_that_does_not_resolve_admits_nobody(string $group): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::NotAllowed),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(allowGroups: [new Dn($group)]),
            ),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unresolvedGroupProvider(): array
    {
        return [
            'not held here' => ['cn=gone,dc=foo,dc=bar'],
            'without members' => ['ou=people,dc=foo,dc=bar'],
            'an alias' => ['cn=site-alias,dc=foo,dc=bar'],
        ];
    }

    #[DataProvider('parkedMemberProvider')]
    public function test_a_deny_group_naming_only_members_held_elsewhere_refuses_no_one(string $parked): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $this->decideBy(
                $this->evaluatorWithParked($parked),
                self::ALICE,
                new CredentialPolicy(denyGroups: [new Dn(self::FAR)]),
            ),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function parkedMemberProvider(): array
    {
        return [
            'as written' => ['member'],
            'spelled with an option' => ['Member;x-site'],
        ];
    }

    public function test_a_deny_group_with_only_other_values_held_elsewhere_refuses_everyone(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::UnresolvedDeny,
                NodeEntry::ATTRIBUTE_DENY_GROUP,
            ),
            $this->decideBy(
                $this->evaluatorWithParked('seeAlso'),
                self::ALICE,
                new CredentialPolicy(denyGroups: [new Dn(self::FAR)]),
            ),
        );
    }

    public function test_an_allow_group_naming_only_members_held_elsewhere_admits_nobody(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::NotAllowed),
            $this->decideBy(
                $this->evaluatorWithParked('member'),
                self::ALICE,
                new CredentialPolicy(allowGroups: [new Dn(self::FAR)]),
            ),
        );
    }

    public function test_a_group_held_here_outside_the_base_does_not_resolve(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::NotAllowed),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(allowGroups: [new Dn(self::SITE)]),
                base: 'ou=people,dc=foo,dc=bar',
            ),
        );
    }

    public function test_an_allow_subtree_admits_the_accounts_under_it(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(allowSubtrees: [new Dn('ou=people,dc=foo,dc=bar')]),
            ),
        );
    }

    public function test_an_allow_subtree_refuses_the_accounts_outside_it(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::NotAllowed),
            $this->decide(
                self::CAROL,
                new CredentialPolicy(allowSubtrees: [new Dn('ou=people,dc=foo,dc=bar')]),
            ),
        );
    }

    public function test_an_allow_subtree_above_the_base_is_matched_by_containment_alone(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(allowSubtrees: [new Dn('dc=bar')]),
            ),
        );
    }

    public function test_an_allow_group_admits_its_members(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(allowGroups: [new Dn(self::SITE)]),
            ),
        );
    }

    public function test_an_allow_value_that_named_nothing_parseable_admits_nobody(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::NotAllowed),
            $this->decide(
                self::ALICE,
                new CredentialPolicy(hasAllow: true),
            ),
        );
    }

    public function test_a_deny_overrides_an_allow(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::DeniedGroup,
                NodeEntry::ATTRIBUTE_DENY_GROUP,
            ),
            $this->decide(
                self::BOB,
                new CredentialPolicy(
                    allowSubtrees: [new Dn('ou=people,dc=foo,dc=bar')],
                    denyGroups: [new Dn(self::ADMINS)],
                ),
            ),
        );
    }

    public function test_a_failure_reading_the_directory_refuses(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend
            ->method('get')
            ->willThrowException(new OperationException('The read failed.'));
        $subject = $this->evaluator(
            $this->accessControl(AclRules::fromEmpty()),
            $backend,
        );

        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::Undecided),
            $this->decideBy(
                $subject,
                self::ALICE,
            ),
        );
    }

    public function test_a_policy_resolved_once_decides_each_account_held_here(): void
    {
        $subject = $this->evaluator($this->accessControl(AclRules::fromEmpty()));
        $policy = $subject->resolve(
            new CredentialPolicy(denyGroups: [new Dn(self::ADMINS)]),
            new Dn(self::BASE),
        );

        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::DeniedGroup,
                NodeEntry::ATTRIBUTE_DENY_GROUP,
            ),
            $subject->decideHeld(
                new Dn(self::BOB),
                $policy,
            ),
        );
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $subject->decideHeld(
                new Dn(self::ALICE),
                $policy,
            ),
        );
    }

    public function test_an_account_decided_as_held_is_not_refused_for_its_entry_missing_here(): void
    {
        $subject = $this->evaluator($this->accessControl(AclRules::fromEmpty()));
        $policy = new CredentialPolicy(denyGroups: [new Dn(self::ADMINS)]);

        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::AccountNotLocal),
            $this->decideBy(
                $subject,
                self::GHOST,
                $policy,
            ),
        );
        $this->assertDecision(
            CredentialPolicyDecision::allow(),
            $subject->decideHeld(
                new Dn(self::GHOST),
                $subject->resolve(
                    $policy,
                    new Dn(self::BASE),
                ),
            ),
        );
    }

    public function test_an_account_held_in_a_reserved_context_is_refused(): void
    {
        $subject = $this->evaluator($this->accessControl(AclRules::fromEmpty()));

        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::ReservedContext),
            $subject->decideHeld(
                new Dn('cn=edge1,cn=nodes,cn=shared'),
                $subject->resolve(
                    new CredentialPolicy(),
                    new Dn(self::BASE),
                ),
            ),
        );
    }

    public function test_a_failure_resolving_a_policy_is_thrown(): void
    {
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend
            ->method('get')
            ->willThrowException(new OperationException('The read failed.'));
        $subject = $this->evaluator(
            $this->accessControl(AclRules::fromEmpty()),
            $backend,
        );

        $this->expectException(OperationException::class);

        $subject->resolve(
            new CredentialPolicy(denyGroups: [new Dn(self::ADMINS)]),
            new Dn(self::BASE),
        );
    }

    public function test_a_failure_deciding_an_account_held_here_is_undecided_and_kept_as_the_cause(): void
    {
        $failure = new OperationException('The read failed.');
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend
            ->method('get')
            ->willReturn(Entry::create(
                self::ADMINS,
                ['objectClass' => ['groupOfNames'], 'member' => [self::BOB]],
            ));
        $backend
            ->method('isGroupMember')
            ->willThrowException($failure);
        $subject = $this->evaluator(
            $this->accessControl(AclRules::fromEmpty()),
            $backend,
        );

        $decision = $subject->decideHeld(
            new Dn(self::BOB),
            $subject->resolve(
                new CredentialPolicy(denyGroups: [new Dn(self::ADMINS)]),
                new Dn(self::BASE),
            ),
        );

        self::assertSame(
            [true, $failure],
            [$decision->isUndecided(), $decision->cause],
        );
    }

    public function test_an_administrators_group_is_read_again_on_each_resolve(): void
    {
        $subject = $this->evaluator($this->accessControl(
            AclRules::fromEmpty()->replaceAdministrators(Subject::group(self::SITE)),
        ));
        $before = $this->decideBy(
            $subject,
            self::ALICE,
        );

        $this->storage->store(EntryFixture::withUuid(Entry::create(
            self::SITE,
            ['objectClass' => ['groupOfNames'], 'cn' => ['site'], 'member' => [self::BOB]],
        )));

        self::assertSame(
            [CredentialPolicyReason::Administrator, CredentialPolicyReason::Allowed],
            [
                $before->reason,
                $this->decideBy(
                    $subject,
                    self::ALICE,
                )->reason,
            ],
        );
    }

    public function test_a_missing_administrators_group_refuses(): void
    {
        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::AdministratorsUndecided),
            $this->decide(
                self::ALICE,
                administrators: Subject::group('cn=missing,dc=foo,dc=bar'),
            ),
        );
    }

    public function test_an_administrators_group_that_cannot_be_decided_refuses_and_keeps_the_cause(): void
    {
        $failure = new OperationException('unreadable');
        $backend = $this->createStub(ReadBackendInterface::class);
        $backend
            ->method('get')
            ->willReturn(Entry::create(
                self::SITE,
                ['objectClass' => ['groupOfNames'], 'member' => [self::BOB]],
            ));
        $backend
            ->method('isGroupMember')
            ->willThrowException($failure);
        $rules = AclRules::fromEmpty()->replaceAdministrators(Subject::group(self::SITE));

        $decision = $this->decideBy(
            $this->evaluator(
                $this->accessControl($rules),
                $backend,
            ),
            self::ALICE,
        );

        self::assertSame(
            [CredentialPolicyReason::AdministratorsUndecided, $failure],
            [$decision->reason, $decision->cause],
        );
    }

    #[DataProvider('administratorsLinkCapProvider')]
    public function test_an_administrators_group_is_read_whole_only_without_a_back_link(
        string $memberAttribute,
        ?int $linkCap,
    ): void {
        $backend = $this->createMock(ReadBackendInterface::class);
        $backend
            ->expects(self::once())
            ->method('get')
            ->with(
                self::anything(),
                self::callback(static fn(EntryProjection $projection): bool => $projection->linkCap === $linkCap),
            )
            ->willReturn(Entry::create(self::SITE));
        $rules = AclRules::fromEmpty()->replaceAdministrators(Subject::group(
            self::SITE,
            $memberAttribute,
        ));

        $this->evaluator(
            $this->accessControl($rules),
            $backend,
        )->resolve(
            new CredentialPolicy(),
            new Dn(self::BASE),
        );
    }

    /**
     * @return array<string, array{string, ?int}>
     */
    public static function administratorsLinkCapProvider(): array
    {
        return [
            'member, found through memberOf' => ['member', EntryProjection::DEFAULT_LINK_CAP],
            'uniqueMember, with no back-link' => ['uniqueMember', null],
        ];
    }

    public function test_the_shape_changes_only_when_what_resolves_changes(): void
    {
        $subject = $this->evaluator($this->accessControl(AclRules::fromEmpty()));
        $policy = new CredentialPolicy(denyGroups: [new Dn(self::SITE), new Dn(self::ADMINS)]);
        $reordered = new CredentialPolicy(denyGroups: [new Dn(self::ADMINS), new Dn(self::SITE)]);
        $before = $subject->resolve(
            $policy,
            new Dn(self::BASE),
        )->shape();
        $sameReordered = $subject->resolve(
            $reordered,
            new Dn(self::BASE),
        )->shape();

        $this->storage->store(EntryFixture::withUuid(Entry::create(
            self::SITE,
            ['objectClass' => ['groupOfNames'], 'cn' => ['site']],
        )));

        self::assertSame(
            [true, false],
            [
                $before === $sameReordered,
                $before === $subject->resolve(
                    $policy,
                    new Dn(self::BASE),
                )->shape(),
            ],
        );
    }

    public function test_a_deny_group_that_is_not_a_group_class_refuses_everyone(): void
    {
        $this->storeNotAGroup();

        $this->assertDecision(
            CredentialPolicyDecision::refuse(
                CredentialPolicyReason::UnresolvedDeny,
                NodeEntry::ATTRIBUTE_DENY_GROUP,
            ),
            $this->decide(
                self::BOB,
                new CredentialPolicy(denyGroups: [new Dn(self::NOT_A_GROUP)]),
            ),
        );
    }

    public function test_an_administrators_group_that_is_not_a_group_class_refuses(): void
    {
        $this->storeNotAGroup();

        $this->assertDecision(
            CredentialPolicyDecision::refuse(CredentialPolicyReason::AdministratorsUndecided),
            $this->decide(
                self::BOB,
                administrators: Subject::group(self::NOT_A_GROUP),
            ),
        );
    }

    public function test_member_sets_decide_group_membership_in_place_of_the_live_groups(): void
    {
        $subject = $this->evaluator($this->accessControl(AclRules::fromEmpty()));
        $policy = $subject->resolve(
            new CredentialPolicy(denyGroups: [new Dn(self::ADMINS)]),
            new Dn(self::BASE),
        )->withMembers(new CredentialMemberSets(denied: [self::ALICE_UUID => true]));

        self::assertSame(
            [CredentialPolicyReason::DeniedGroup, CredentialPolicyReason::Allowed],
            [
                $subject->decideHeld(
                    new Dn(self::ALICE),
                    $policy,
                    self::ALICE_UUID,
                )->reason,
                $subject->decideHeld(
                    new Dn(self::BOB),
                    $policy,
                    self::BOB_UUID,
                )->reason,
            ],
        );
    }

    public function test_member_sets_decide_the_allow_and_administrators_groups(): void
    {
        $subject = $this->evaluator($this->accessControl(
            AclRules::fromEmpty()->replaceAdministrators(Subject::group(self::ADMINS)),
        ));
        $policy = $subject->resolve(
            new CredentialPolicy(allowGroups: [new Dn(self::SITE)]),
            new Dn(self::BASE),
        )->withMembers(new CredentialMemberSets(
            allowed: [self::BOB_UUID => true],
            administrators: [self::ALICE_UUID => true],
        ));

        self::assertSame(
            [CredentialPolicyReason::Administrator, CredentialPolicyReason::Allowed],
            [
                $subject->decideHeld(
                    new Dn(self::ALICE),
                    $policy,
                    self::ALICE_UUID,
                )->reason,
                $subject->decideHeld(
                    new Dn(self::BOB),
                    $policy,
                    self::BOB_UUID,
                )->reason,
            ],
        );
    }

    public function test_member_sets_leave_an_account_without_its_uuid_undecided(): void
    {
        $subject = $this->evaluator($this->accessControl(AclRules::fromEmpty()));

        $decision = $subject->decideHeld(
            new Dn(self::ALICE),
            $subject->resolve(
                new CredentialPolicy(),
                new Dn(self::BASE),
            )->withMembers(new CredentialMemberSets()),
        );

        self::assertTrue($decision->isUndecided());
    }

    public function test_the_shape_changes_when_an_administrators_group_goes_missing(): void
    {
        $subject = $this->evaluator($this->accessControl(
            AclRules::fromEmpty()->replaceAdministrators(Subject::group(self::FAR)),
        ));
        $before = $subject->resolve(
            new CredentialPolicy(),
            new Dn(self::BASE),
        )->shape();

        $this->storage->remove(new Dn(self::FAR));

        self::assertNotSame(
            $before,
            $subject->resolve(
                new CredentialPolicy(),
                new Dn(self::BASE),
            )->shape(),
        );
    }

    public function test_the_shape_changes_with_the_administrators_named(): void
    {
        $shapes = [];

        foreach ([self::ALICE, self::BOB, self::ALICE] as $administrator) {
            $shapes[] = $this->evaluator($this->accessControl(
                AclRules::fromEmpty()->replaceAdministrators(Subject::dn($administrator)),
            ))->resolve(
                new CredentialPolicy(),
                new Dn(self::BASE),
            )->shape();
        }

        self::assertSame(
            [false, true],
            [
                $shapes[0] === $shapes[1],
                $shapes[0] === $shapes[2],
            ],
        );
    }

    public function test_the_administrators_generation_counts_each_reload(): void
    {
        $accessControl = $this->accessControl(AclRules::fromEmpty());
        $subject = $this->evaluator($accessControl);
        $before = $subject->administratorsGeneration();

        $accessControl->replace(new RuleBasedAccessControl(AclRules::fromEmpty()));

        self::assertSame(
            $before + 1,
            $subject->administratorsGeneration(),
        );
    }

    private function decide(
        string $account,
        CredentialPolicy $policy = new CredentialPolicy(),
        ?SubjectMatcherInterface $administrators = null,
        string $base = self::BASE,
    ): CredentialPolicyDecision {
        $rules = AclRules::fromEmpty()->replaceAdministrators(...array_filter([$administrators]));

        return $this->decideBy(
            $this->evaluator($this->accessControl($rules)),
            $account,
            $policy,
            $base,
        );
    }

    private function decideBy(
        CredentialPolicyEvaluator $evaluator,
        string $account,
        CredentialPolicy $policy = new CredentialPolicy(),
        string $base = self::BASE,
    ): CredentialPolicyDecision {
        return $evaluator->decide(
            new Dn($account),
            $evaluator->resolve(
                $policy,
                new Dn($base),
            ),
        );
    }

    private function evaluator(
        ReloadableAccessControl $accessControl,
        ?ReadBackendInterface $backend = null,
        ReferenceIntegrityInterface $references = new ResolvedReferences(),
    ): CredentialPolicyEvaluator {
        return new CredentialPolicyEvaluator(
            $backend ?? $this->backend,
            $accessControl,
            new AttributeTypeSpelling($this->serverOptions()->getSchema()),
            $references,
            new LinkedAttributes($this->serverOptions()->getSchema()),
        );
    }

    private function storeNotAGroup(): void
    {
        $this->storage->store(EntryFixture::withUuid(Entry::create(
            self::NOT_A_GROUP,
            ['objectClass' => ['device', 'extensibleObject'], 'cn' => ['not-a-group'], 'member' => [self::BOB]],
        )));
    }

    private function evaluatorWithParked(string $attribute): CredentialPolicyEvaluator
    {
        $references = $this->createStub(ReferenceIntegrityInterface::class);
        $references
            ->method('unresolvedReferences')
            ->willReturn([$attribute]);

        return $this->evaluator(
            $this->accessControl(AclRules::fromEmpty()),
            references: $references,
        );
    }

    private function accessControl(AclRules $rules): ReloadableAccessControl
    {
        $accessControl = new ReloadableAccessControl(new RuleBasedAccessControl($rules));
        $accessControl->setBackend($this->backend);

        return $accessControl;
    }

    private function assertDecision(
        CredentialPolicyDecision $expected,
        CredentialPolicyDecision $actual,
    ): void {
        self::assertSame(
            [$expected->reason, $expected->attribute],
            [$actual->reason, $actual->attribute],
        );
    }
}
