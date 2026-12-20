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

namespace Tests\Unit\FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialMemberSets;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeType;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\InMemoryChangeJournal;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeReadGuardInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\ChangeStream;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Read\NoChangeReadGuard;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ReplicaId;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupClosureInterface;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupWatch;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\WatchedGroups;
use PHPUnit\Framework\TestCase;

use function strtoupper;

use const PHP_INT_MAX;

final class GroupWatchTest extends TestCase
{
    private const GROUP = 'cn=deny,ou=groups,dc=foo,dc=bar';

    private const GROUP_UUID = '7d3e1a52-3b9c-4f3e-9b0a-1c2d3e4f5a6b';

    private const OTHER_UUID = '0c1d2e3f-4a5b-4c6d-8e7f-8091a2b3c4d5';

    private InMemoryChangeJournal $journal;

    private GroupWatch $subject;

    protected function setUp(): void
    {
        $schema = SchemaResource::Core->load();
        $this->journal = new InMemoryChangeJournal(new ReplicaId('test-origin'));
        $closure = $this->createStub(GroupClosureInterface::class);
        $closure
            ->method('close')
            ->willReturn($this->watched());

        $this->subject = new GroupWatch(
            $closure,
            new ChangeStream($this->journal),
            new LinkedAttributes($schema),
            new AttributeTypeSpelling($schema),
        );
    }

    public function test_the_groups_are_closed_through_the_head_read_after_them(): void
    {
        $this->append(
            ChangeType::Modify,
            'cn=a,dc=foo,dc=bar',
            self::OTHER_UUID,
        );
        $this->append(
            ChangeType::Modify,
            'cn=a,dc=foo,dc=bar',
            self::OTHER_UUID,
        );

        self::assertSame(
            2,
            $this->subject->watch(
                new CredentialPolicy(),
                new Dn('dc=foo,dc=bar'),
                false,
            )->closedThrough,
        );
    }

    public function test_a_change_to_a_watched_group_touches_it(): void
    {
        $this->append(
            ChangeType::Modify,
            self::GROUP,
            strtoupper(self::GROUP_UUID),
        );

        self::assertTrue($this->isTouched());
    }

    public function test_a_modify_of_another_entry_does_not_touch_it(): void
    {
        $this->append(
            ChangeType::Modify,
            'cn=alice,ou=people,dc=foo,dc=bar',
            self::OTHER_UUID,
        );

        self::assertFalse($this->isTouched());
    }

    public function test_any_add_touches_them_when_an_entry_can_join_by_arriving_at_a_name(): void
    {
        $this->append(
            ChangeType::Add,
            'cn=alice,ou=people,dc=foo,dc=bar',
            self::OTHER_UUID,
        );

        self::assertTrue($this->isTouched($this->watched(joinsOnArrival: true)));
    }

    public function test_any_rename_touches_them_when_an_entry_can_join_by_arriving_at_a_name(): void
    {
        $this->append(
            ChangeType::ModRdn,
            'cn=bob,ou=people,dc=foo,dc=bar',
            self::OTHER_UUID,
            previousDn: 'cn=robert,ou=people,dc=foo,dc=bar',
        );

        self::assertTrue($this->isTouched($this->watched(joinsOnArrival: true)));
    }

    public function test_an_add_elsewhere_does_not_touch_them_when_entries_join_only_by_their_groups(): void
    {
        $this->append(
            ChangeType::Add,
            'cn=alice,ou=people,dc=foo,dc=bar',
            self::OTHER_UUID,
        );

        self::assertFalse($this->isTouched());
    }

    public function test_a_modify_of_the_container_above_a_named_group_does_not_touch_it(): void
    {
        $this->append(
            ChangeType::Modify,
            'ou=groups,dc=foo,dc=bar',
            self::OTHER_UUID,
        );

        self::assertFalse($this->isTouched());
    }

    public function test_an_add_at_a_named_dn_touches_it(): void
    {
        $this->append(
            ChangeType::Add,
            'cn=missing,ou=groups,dc=foo,dc=bar',
            self::OTHER_UUID,
        );

        self::assertTrue($this->isTouched());
    }

    public function test_an_add_above_a_named_dn_does_not_touch_it(): void
    {
        $this->append(
            ChangeType::Add,
            'ou=groups,dc=foo,dc=bar',
            self::OTHER_UUID,
        );

        self::assertFalse($this->isTouched());
    }

    public function test_a_rename_away_from_above_a_named_dn_touches_it(): void
    {
        $this->append(
            ChangeType::ModRdn,
            'ou=old-groups,dc=foo,dc=bar',
            self::OTHER_UUID,
            previousDn: 'ou=groups,dc=foo,dc=bar',
        );

        self::assertTrue($this->isTouched());
    }

    public function test_a_rename_into_place_above_a_named_dn_touches_it(): void
    {
        $this->append(
            ChangeType::ModRdn,
            'ou=groups,dc=foo,dc=bar',
            self::OTHER_UUID,
            previousDn: 'ou=staging,dc=foo,dc=bar',
        );

        self::assertTrue($this->isTouched());
    }

    public function test_a_delete_above_a_named_dn_touches_it(): void
    {
        $this->append(
            ChangeType::Delete,
            'ou=groups,dc=foo,dc=bar',
            self::OTHER_UUID,
        );

        self::assertTrue($this->isTouched($this->watched(closedThrough: 0)));
    }

    public function test_reading_stops_at_the_first_change_that_touches_them(): void
    {
        $this->append(
            ChangeType::Modify,
            self::GROUP,
            self::GROUP_UUID,
        );
        $this->append(
            ChangeType::Modify,
            'cn=alice,ou=people,dc=foo,dc=bar',
            self::OTHER_UUID,
        );
        $guard = $this->createMock(ChangeReadGuardInterface::class);
        $guard
            ->expects(self::once())
            ->method('beforeRecord');

        self::assertTrue($this->subject->isTouched(
            $this->watched(),
            0,
            2,
            $guard,
        ));
    }

    public function test_nothing_is_read_when_nothing_is_watched(): void
    {
        $this->append(
            ChangeType::Modify,
            self::GROUP,
            self::GROUP_UUID,
        );
        $guard = $this->createMock(ChangeReadGuardInterface::class);
        $guard
            ->expects(self::never())
            ->method('beforeRecord');

        self::assertFalse($this->subject->isTouched(
            new WatchedGroups(),
            0,
            1,
            $guard,
        ));
    }

    public function test_a_group_deleted_before_the_groups_were_read_touches_them_though_it_held_no_values(): void
    {
        $this->append(
            ChangeType::Delete,
            'cn=team,ou=groups,dc=foo,dc=bar',
            self::OTHER_UUID,
            Entry::create(
                'cn=team,ou=groups,dc=foo,dc=bar',
                ['objectClass' => ['groupOfNames', 'top'], 'cn' => ['team']],
            ),
        );

        self::assertTrue($this->isTouched());
    }

    public function test_a_group_deleted_after_the_groups_were_read_does_not_touch_them(): void
    {
        $this->append(
            ChangeType::Delete,
            'cn=team,ou=groups,dc=foo,dc=bar',
            self::OTHER_UUID,
            Entry::create(
                'cn=team,ou=groups,dc=foo,dc=bar',
                ['objectClass' => ['groupOfNames', 'top'], 'cn' => ['team']],
            ),
        );

        self::assertFalse($this->isTouched($this->watched(closedThrough: 0)));
    }

    public function test_an_account_deleted_before_the_groups_were_read_does_not_touch_them(): void
    {
        $this->append(
            ChangeType::Delete,
            'cn=alice,ou=people,dc=foo,dc=bar',
            self::OTHER_UUID,
            Entry::create(
                'cn=alice,ou=people,dc=foo,dc=bar',
                ['objectClass' => ['person', 'top'], 'cn' => ['alice'], 'sn' => ['alice']],
            ),
        );

        self::assertFalse($this->isTouched());
    }

    public function test_only_the_changes_within_the_range_are_read(): void
    {
        $this->append(
            ChangeType::Modify,
            self::GROUP,
            self::GROUP_UUID,
        );
        $this->append(
            ChangeType::Modify,
            'cn=alice,ou=people,dc=foo,dc=bar',
            self::OTHER_UUID,
        );
        $this->append(
            ChangeType::Modify,
            self::GROUP,
            self::GROUP_UUID,
        );

        self::assertFalse($this->subject->isTouched(
            $this->watched(),
            1,
            2,
            new NoChangeReadGuard(),
        ));
    }

    public function test_who_moved_between_two_reads_is_named(): void
    {
        self::assertSame(
            [self::OTHER_UUID],
            $this->subject->moved(
                new WatchedGroups(members: new CredentialMemberSets()),
                new WatchedGroups(
                    members: new CredentialMemberSets(denied: [self::OTHER_UUID => true]),
                    closedThrough: 0,
                ),
                0,
                new NoChangeReadGuard(),
            ),
        );
    }

    public function test_who_moved_but_changed_after_the_head_is_left_to_its_own_change(): void
    {
        $this->append(
            ChangeType::Modify,
            'cn=alice,ou=people,dc=foo,dc=bar',
            strtoupper(self::OTHER_UUID),
        );

        self::assertSame(
            [],
            $this->subject->moved(
                new WatchedGroups(members: new CredentialMemberSets()),
                new WatchedGroups(
                    members: new CredentialMemberSets(denied: [self::OTHER_UUID => true]),
                    closedThrough: $this->journal->head()->seq,
                ),
                0,
                new NoChangeReadGuard(),
            ),
        );
    }

    private function isTouched(?WatchedGroups $watched = null): bool
    {
        return $this->subject->isTouched(
            $watched ?? $this->watched(),
            0,
            $this->journal->head()->seq,
            new NoChangeReadGuard(),
        );
    }

    private function watched(
        int $closedThrough = PHP_INT_MAX,
        bool $joinsOnArrival = false,
    ): WatchedGroups {
        return new WatchedGroups(
            [self::GROUP_UUID => true],
            [
                new Dn(self::GROUP),
                new Dn('cn=missing,ou=groups,dc=foo,dc=bar'),
            ],
            ['member'],
            joinsOnArrival: $joinsOnArrival,
            closedThrough: $closedThrough,
        );
    }

    private function append(
        ChangeType $type,
        string $dn,
        string $uuid,
        ?Entry $preImage = null,
        ?string $previousDn = null,
    ): void {
        $this->journal->append(new PendingChange(
            changeType: $type,
            dn: new Dn($dn),
            entryUuid: $uuid,
            authzId: AuthzId::anonymous(),
            previousDn: $previousDn === null
                ? null
                : new Dn($previousDn),
            preImage: $preImage,
        ));
    }
}
