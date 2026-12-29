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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Access;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\CredentialPolicyUnavailableException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialMemberSets;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyDecision;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyEvaluator;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicyReason;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\NodeCredentialPolicies;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\ResolvedAdministrators;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\ResolvedCredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\NoChangeReadGuard;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\NoOperationSignal;
use FreeDSx\Ldap\Server\Backend\Storage\Search\Options\OperationSignalInterface;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupWatch;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\WatchedGroups;
use FreeDSx\Ldap\Sync\Provider\Access\PolicyCredentialWithholding;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class PolicyCredentialWithholdingTest extends TestCase
{
    private const ACCOUNT = 'cn=alice,dc=example,dc=com';

    private const UUID = '6f1c2b4e-0000-4000-8000-000000000001';

    private CredentialPolicyEvaluator&MockObject $evaluator;

    private NodeCredentialPolicies&MockObject $policies;

    private CredentialPolicy $policy;

    private ?CredentialPolicyReason $unavailable = null;

    private int $generation = 0;

    private bool $isAdministratorsUndecided = false;

    private GroupWatch&MockObject $groups;

    protected function setUp(): void
    {
        $this->policy = new CredentialPolicy();
        $this->evaluator = $this->createMock(CredentialPolicyEvaluator::class);
        $this->policies = $this->createMock(NodeCredentialPolicies::class);
        $this->groups = $this->createMock(GroupWatch::class);

        $this->policies
            ->method('read')
            ->willReturnCallback(fn(): CredentialPolicy => $this->unavailable === null
                ? $this->policy
                : throw new CredentialPolicyUnavailableException($this->unavailable));
        $this->evaluator
            ->method('resolve')
            ->willReturnCallback(fn(CredentialPolicy $policy) => new ResolvedCredentialPolicy(
                $policy,
                [],
                [],
                [],
                [],
                $this->isAdministratorsUndecided
                    ? ResolvedAdministrators::undecided()
                    : new ResolvedAdministrators(),
            ));
        $this->evaluator
            ->method('administratorsGeneration')
            ->willReturnCallback(fn(): int => $this->generation);
    }

    public function test_an_entry_without_credentials_is_sent_without_a_decision(): void
    {
        $entry = Entry::create(
            self::ACCOUNT,
            ['cn' => 'alice'],
        );
        $this->evaluator
            ->expects(self::never())
            ->method('decideHeld');

        self::assertSame(
            $entry,
            $this->subject()->withheldFrom($entry),
        );
    }

    public function test_the_credentials_of_an_admitted_account_are_sent(): void
    {
        $entry = $this->account();
        $this->decides(CredentialPolicyDecision::allow());

        self::assertSame(
            $entry,
            $this->subject()->withheldFrom($entry),
        );
    }

    public function test_the_credentials_of_a_refused_account_are_withheld_by_any_options(): void
    {
        $this->decides(CredentialPolicyDecision::refuse(CredentialPolicyReason::Administrator));

        $sent = $this->subject()->withheldFrom($this->account());

        self::assertSame(
            ['cn', 'pwdFailureTime'],
            array_map(
                static fn($attribute): string => $attribute->getName(),
                $sent->getAttributes(),
            ),
        );
    }

    public function test_an_account_that_cannot_be_decided_ends_the_sync_with_what_failed_as_the_cause(): void
    {
        $failure = new StorageIoException('The connection to the database was lost.');
        $this->decides(CredentialPolicyDecision::undecided(
            CredentialPolicyReason::Undecided,
            $failure,
        ));

        $this->expectExceptionObject(new OperationException(
            'The credentials a node may be sent could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        try {
            $this->subject()->withheldFrom($this->account());
        } catch (OperationException $e) {
            self::assertSame(
                $failure,
                $e->getPrevious(),
            );

            throw $e;
        }
    }

    public function test_a_policy_that_cannot_be_read_is_not_served(): void
    {
        $this->unavailable = CredentialPolicyReason::PolicyUnreadable;

        $this->expectExceptionObject(new OperationException(
            'The credentials a node may be sent could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        $this->subject();
    }

    public function test_a_node_removed_during_the_sync_is_denied_access(): void
    {
        $subject = $this->subject();
        $this->unavailable = CredentialPolicyReason::OwnNodeMissing;

        $this->expectExceptionObject(new OperationException(
            'Access denied.',
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
        ));

        $subject->isPolicyReplaced();
    }

    public function test_a_reload_of_the_access_rules_is_noticed(): void
    {
        $subject = $this->subject();
        $before = $subject->isAccessReloaded();
        ++$this->generation;

        self::assertSame(
            [false, true],
            [$before, $subject->isAccessReloaded()],
        );
    }

    public function test_a_changed_policy_is_noticed(): void
    {
        $subject = $this->subject();
        $marker = $subject->marker();
        $this->policy = new CredentialPolicy(denySubtrees: [new Dn('ou=admins,dc=example,dc=com')]);

        self::assertTrue($subject->isPolicyReplaced());
        self::assertSame(
            $marker,
            $subject->marker(),
        );
    }

    public function test_an_unchanged_policy_is_not_resolved_to_tell_it_was_not_replaced(): void
    {
        $subject = $this->subject();
        $this->evaluator
            ->expects(self::never())
            ->method('resolve');

        self::assertFalse($subject->isPolicyReplaced());
    }

    public function test_what_the_policy_names_resolving_differently_is_noticed_as_a_change(): void
    {
        $subject = $this->subject();
        $before = $subject->isResolutionChanged();
        $this->isAdministratorsUndecided = true;

        self::assertSame(
            [false, true],
            [$before, $subject->isResolutionChanged()],
        );
    }

    public function test_untouched_groups_are_not_read_again(): void
    {
        $this->groups
            ->expects(self::once())
            ->method('watch')
            ->willReturn(new WatchedGroups(members: new CredentialMemberSets()));
        $this->groups
            ->method('isTouched')
            ->willReturn(false);

        self::assertSame(
            [],
            $this->subject(true)->changedMembers(
                1,
                5,
                new NoOperationSignal(),
            ),
        );
    }

    public function test_touched_groups_are_read_again_and_who_moved_is_returned(): void
    {
        $before = new WatchedGroups(members: new CredentialMemberSets());
        $after = new WatchedGroups(members: new CredentialMemberSets(denied: [self::UUID => true]));
        $signal = new NoOperationSignal();
        $this->groups
            ->method('watch')
            ->willReturnOnConsecutiveCalls(
                $before,
                $after,
            );
        $this->groups
            ->method('isTouched')
            ->willReturn(true);
        $this->groups
            ->expects(self::once())
            ->method('moved')
            ->with(
                $before,
                $after,
                5,
            )
            ->willReturn([self::UUID]);

        self::assertSame(
            [self::UUID],
            $this->subject(true)->changedMembers(
                1,
                5,
                $signal,
            ),
        );
    }

    public function test_the_poll_s_own_changes_are_decided_by_the_groups_read_again(): void
    {
        $after = new CredentialMemberSets(denied: [self::UUID => true]);
        $this->groups
            ->method('watch')
            ->willReturnOnConsecutiveCalls(
                new WatchedGroups(members: new CredentialMemberSets()),
                new WatchedGroups(members: $after),
            );
        $this->groups
            ->method('isTouched')
            ->willReturn(true);
        $this->evaluator
            ->expects(self::once())
            ->method('decideHeld')
            ->with(
                new Dn(self::ACCOUNT),
                self::callback(static fn(ResolvedCredentialPolicy $resolved): bool => $resolved->members === $after),
                self::UUID,
            )
            ->willReturn(CredentialPolicyDecision::allow());
        $subject = $this->subject(true);

        $subject->changedMembers(
            1,
            5,
            new NoOperationSignal(),
        );
        $subject->withheldFrom(
            $this->account(),
            self::UUID,
        );
    }

    public function test_a_cancel_while_the_groups_are_read_again_is_not_turned_into_unavailable(): void
    {
        $signalled = new OperationSignalledException();
        $this->groups
            ->method('watch')
            ->willReturnCallback(static function (
                CredentialPolicy $policy,
                Dn $base,
                bool $withMembers,
                OperationSignalInterface $signal,
            ) use ($signalled): WatchedGroups {
                if ($signal instanceof NoOperationSignal) {
                    return new WatchedGroups(members: new CredentialMemberSets());
                }

                throw $signalled;
            });
        $this->groups
            ->method('isTouched')
            ->willReturn(true);

        $this->expectExceptionObject($signalled);

        $this->subject(true)->changedMembers(
            1,
            5,
            new Cancellation(),
        );
    }

    public function test_groups_that_cannot_be_read_again_are_not_served(): void
    {
        $this->groups
            ->method('watch')
            ->willReturnOnConsecutiveCalls(
                new WatchedGroups(members: new CredentialMemberSets()),
                self::throwException(new OperationException('unreadable')),
            );
        $this->groups
            ->method('isTouched')
            ->willReturn(true);

        $this->expectExceptionObject(new OperationException(
            'The credentials a node may be sent could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        $this->subject(true)->changedMembers(
            1,
            5,
            new NoOperationSignal(),
        );
    }

    public function test_a_sync_that_does_not_persist_has_no_members_to_move(): void
    {
        $this->groups
            ->expects(self::never())
            ->method('isTouched');

        self::assertSame(
            [],
            $this->subject()->changedMembers(
                1,
                5,
                new NoOperationSignal(),
            ),
        );
    }

    public function test_the_marker_carries_what_resolved(): void
    {
        $resolved = $this->subject()->marker();
        $this->isAdministratorsUndecided = true;

        self::assertNotSame(
            $resolved,
            $this->subject()->marker(),
        );
    }

    public function test_the_groups_are_read_once_without_members_and_asked_of_each_range(): void
    {
        $watched = (new WatchedGroups())->withClosedThrough(0);
        $guard = new NoChangeReadGuard();
        $this->groups
            ->expects(self::once())
            ->method('watch')
            ->with(
                $this->policy,
                new Dn('dc=example,dc=com'),
                false,
            )
            ->willReturn($watched);
        $this->groups
            ->method('isTouched')
            ->willReturnMap([
                [$watched, 1, 5, $guard, false],
                [$watched, 5, 9, $guard, true],
            ]);
        $subject = $this->subject();

        self::assertSame(
            [false, true],
            [
                $subject->areGroupsChanged(
                    1,
                    5,
                    $guard,
                ),
                $subject->areGroupsChanged(
                    5,
                    9,
                    $guard,
                ),
            ],
        );
    }

    public function test_a_reload_while_the_groups_are_read_is_noticed(): void
    {
        $this->groups
            ->method('watch')
            ->willReturnCallback(function (): WatchedGroups {
                ++$this->generation;

                return new WatchedGroups();
            });
        $subject = $this->subject();

        $subject->areGroupsChanged(
            1,
            5,
            new NoChangeReadGuard(),
        );

        self::assertTrue($subject->isAccessReloaded());
    }

    public function test_groups_that_cannot_be_read_are_not_served(): void
    {
        $this->groups
            ->method('watch')
            ->willThrowException(new OperationException('unreadable'));

        $this->expectExceptionObject(new OperationException(
            'The credentials a node may be sent could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        $this->subject()->areGroupsChanged(
            1,
            5,
            new NoChangeReadGuard(),
        );
    }

    public function test_a_range_is_read_through_where_the_groups_were_read(): void
    {
        $guard = new NoChangeReadGuard();
        $watched = (new WatchedGroups())->withClosedThrough(7);
        $this->groups
            ->method('watch')
            ->willReturn($watched);
        $this->groups
            ->expects(self::once())
            ->method('isTouched')
            ->with(
                $watched,
                1,
                7,
                $guard,
            )
            ->willReturn(true);

        self::assertTrue($this->subject()->areGroupsChanged(
            1,
            5,
            $guard,
        ));
    }

    public function test_a_persisting_sync_reads_the_groups_with_their_members_before_they_resolve(): void
    {
        $order = [];
        $this->groups
            ->expects(self::once())
            ->method('watch')
            ->with(
                $this->policy,
                new Dn('dc=example,dc=com'),
                true,
            )
            ->willReturnCallback(static function () use (&$order): WatchedGroups {
                $order[] = 'watch';

                return new WatchedGroups(members: new CredentialMemberSets());
            });
        $evaluator = $this->createMock(CredentialPolicyEvaluator::class);
        $evaluator
            ->method('resolve')
            ->willReturnCallback(static function (CredentialPolicy $policy) use (&$order): ResolvedCredentialPolicy {
                $order[] = 'resolve';

                return new ResolvedCredentialPolicy(
                    $policy,
                    [],
                    [],
                    [],
                    [],
                    new ResolvedAdministrators(),
                );
            });

        $this->subject(
            true,
            $evaluator,
        );

        self::assertSame(
            ['watch', 'resolve'],
            $order,
        );
    }

    public function test_a_reload_while_a_persisting_sync_reads_its_members_is_not_served(): void
    {
        $this->groups
            ->method('watch')
            ->willReturnCallback(function (): WatchedGroups {
                ++$this->generation;

                return new WatchedGroups(members: new CredentialMemberSets());
            });

        $this->expectExceptionObject(new OperationException(
            'The credentials a node may be sent could not be decided.',
            ResultCode::UNAVAILABLE,
        ));

        $this->subject(true);
    }

    public function test_a_persisting_sync_decides_an_account_by_the_member_sets_and_its_uuid(): void
    {
        $members = new CredentialMemberSets(denied: [self::UUID => true]);
        $this->groups
            ->method('watch')
            ->willReturn(new WatchedGroups(members: $members));
        $this->evaluator
            ->expects(self::once())
            ->method('decideHeld')
            ->with(
                new Dn(self::ACCOUNT),
                self::callback(static fn(ResolvedCredentialPolicy $resolved): bool => $resolved->members === $members),
                self::UUID,
            )
            ->willReturn(CredentialPolicyDecision::allow());

        $this->subject(true)->withheldFrom(
            $this->account(),
            self::UUID,
        );
    }

    public function test_a_refresh_alone_decides_without_member_sets(): void
    {
        $this->groups
            ->expects(self::never())
            ->method('watch');
        $this->evaluator
            ->expects(self::once())
            ->method('decideHeld')
            ->with(
                new Dn(self::ACCOUNT),
                self::callback(static fn(ResolvedCredentialPolicy $resolved): bool => $resolved->members === null),
                self::UUID,
            )
            ->willReturn(CredentialPolicyDecision::allow());

        $this->subject()->withheldFrom(
            $this->account(),
            self::UUID,
        );
    }

    private function subject(
        bool $persists = false,
        ?CredentialPolicyEvaluator $evaluator = null,
    ): PolicyCredentialWithholding {
        return new PolicyCredentialWithholding(
            $evaluator ?? $this->evaluator,
            $this->policies,
            SchemaResource::Core->load(),
            new NodeId('edge1'),
            new Dn('dc=example,dc=com'),
            $this->groups,
            $persists,
        );
    }

    private function decides(CredentialPolicyDecision $decision): void
    {
        $this->evaluator
            ->method('decideHeld')
            ->willReturn($decision);
    }

    private function account(): Entry
    {
        return Entry::fromArray(
            self::ACCOUNT,
            [
                'cn' => ['alice'],
                'userPassword;binary' => ['{SSHA}abc'],
                'pwdHistory' => ['20260101000000Z#1.3.6.1.4.1.1466.115.121.1.40#9#{SSHA}def'],
                'pwdFailureTime' => ['20260101000000Z'],
            ],
        );
    }
}
