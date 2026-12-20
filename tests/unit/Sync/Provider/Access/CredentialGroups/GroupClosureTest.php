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
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\AccessControl\AccessControlInterface;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Preset\RulePresets;
use FreeDSx\Ldap\Server\AccessControl\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Backend\Auth\CredentialPolicy\CredentialPolicy;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\GroupClosure;
use FreeDSx\Ldap\Sync\Provider\Access\CredentialGroups\WatchedGroups;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class GroupClosureTest extends TestCase
{
    use ServerContainerTrait;

    private const BASE = 'dc=foo,dc=bar';

    private const ALICE = 'cn=alice,ou=people,dc=foo,dc=bar';

    private const DENY = 'cn=deny,ou=groups,dc=foo,dc=bar';

    private const TEAM = 'cn=team,ou=groups,dc=foo,dc=bar';

    private const EMPTY = 'cn=empty,ou=groups,dc=foo,dc=bar';

    private const LOOP_A = 'cn=loop-a,ou=groups,dc=foo,dc=bar';

    private const LOOP_B = 'cn=loop-b,ou=groups,dc=foo,dc=bar';

    private const UNIQUE = 'cn=unique,ou=groups,dc=foo,dc=bar';

    private const WIDE = 'cn=wide,ou=groups,dc=foo,dc=bar';

    private InMemoryStorage $storage;

    private ReadBackendInterface $backend;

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
                'ou=groups,dc=foo,dc=bar',
                ['objectClass' => ['organizationalUnit'], 'ou' => ['groups']],
            ),
            Entry::create(
                self::ALICE,
                ['objectClass' => ['person'], 'cn' => ['alice'], 'sn' => ['alice']],
            ),
            Entry::create(
                self::EMPTY,
                ['objectClass' => ['groupOfNames'], 'cn' => ['empty']],
            ),
            Entry::create(
                self::TEAM,
                ['objectClass' => ['groupOfNames'], 'cn' => ['team'], 'member' => [self::ALICE]],
            ),
            Entry::create(
                self::DENY,
                ['objectClass' => ['groupOfNames'], 'cn' => ['deny'], 'member' => [self::TEAM, self::EMPTY]],
            ),
            Entry::create(
                self::LOOP_A,
                ['objectClass' => ['groupOfNames'], 'cn' => ['loop-a']],
            ),
            Entry::create(
                self::LOOP_B,
                ['objectClass' => ['groupOfNames'], 'cn' => ['loop-b'], 'member' => [self::LOOP_A]],
            ),
            Entry::create(
                self::UNIQUE,
                ['objectClass' => ['groupOfUniqueNames'], 'cn' => ['unique'], 'uniqueMember' => [self::TEAM]],
            ),
        );
        $this->storage->store(EntryFixture::withUuid(Entry::create(
            self::LOOP_A,
            ['objectClass' => ['groupOfNames'], 'cn' => ['loop-a'], 'member' => [self::LOOP_B]],
        )));
        $this->backend = $this->backendFor($this->storage);
    }

    public function test_a_policy_group_and_every_group_nested_in_it_are_watched(): void
    {
        $watched = $this->close(new CredentialPolicy(denyGroups: [new Dn(self::DENY)]));

        self::assertSame(
            [true, true, true, false],
            [
                $watched->isWatched($this->uuidOf(self::DENY)),
                $watched->isWatched($this->uuidOf(self::TEAM)),
                $watched->isWatched($this->uuidOf(self::EMPTY)),
                $watched->isWatched($this->uuidOf(self::ALICE)),
            ],
        );
    }

    public function test_groups_nested_in_a_cycle_are_each_watched_once(): void
    {
        $watched = $this->close(new CredentialPolicy(allowGroups: [new Dn(self::LOOP_A)]));

        self::assertSame(
            [true, true],
            [
                $watched->isWatched($this->uuidOf(self::LOOP_A)),
                $watched->isWatched($this->uuidOf(self::LOOP_B)),
            ],
        );
    }

    public function test_a_missing_group_is_named_without_being_watched(): void
    {
        $missing = 'cn=missing,ou=groups,dc=foo,dc=bar';
        $watched = $this->close(new CredentialPolicy(denyGroups: [new Dn($missing)]));

        self::assertSame(
            [true, false],
            [
                $watched->isNamed(new Dn($missing)),
                $watched->isWatched($this->uuidOf($missing)),
            ],
        );
    }

    public function test_a_policy_group_outside_the_base_is_neither_named_nor_watched(): void
    {
        $watched = $this->close(
            new CredentialPolicy(denyGroups: [new Dn(self::DENY)]),
            base: 'ou=people,dc=foo,dc=bar',
        );

        self::assertSame(
            [false, false],
            [
                $watched->isNamed(new Dn(self::DENY)),
                $watched->isWatched($this->uuidOf(self::DENY)),
            ],
        );
    }

    public function test_a_subtree_is_named_without_being_watched(): void
    {
        $watched = $this->close(new CredentialPolicy(denySubtrees: [new Dn('ou=people,dc=foo,dc=bar')]));

        self::assertSame(
            [true, false],
            [
                $watched->isNamed(new Dn('ou=people,dc=foo,dc=bar')),
                $watched->isWatched($this->uuidOf('ou=people,dc=foo,dc=bar')),
            ],
        );
    }

    public function test_an_administrators_group_without_a_back_link_is_watched_without_its_members(): void
    {
        $watched = $this->close(
            new CredentialPolicy(),
            Subject::group(
                self::UNIQUE,
                'uniqueMember',
            ),
        );

        self::assertSame(
            [true, false, true, []],
            [
                $watched->isWatched($this->uuidOf(self::UNIQUE)),
                $watched->isWatched($this->uuidOf(self::TEAM)),
                $watched->isNamed(new Dn(self::UNIQUE)),
                $watched->nestedBy,
            ],
        );
    }

    public function test_an_administrators_group_is_followed_through_its_nested_groups(): void
    {
        $watched = $this->close(
            new CredentialPolicy(),
            Subject::group(self::DENY),
        );

        self::assertSame(
            [true, true, ['member']],
            [
                $watched->isWatched($this->uuidOf(self::DENY)),
                $watched->isWatched($this->uuidOf(self::TEAM)),
                $watched->nestedBy,
            ],
        );
    }

    public function test_more_groups_at_one_level_than_one_search_names_are_all_watched(): void
    {
        $members = [];

        for ($i = 0; $i < 150; $i++) {
            $members[] = 'cn=sub' . $i . ',ou=groups,dc=foo,dc=bar';
            $this->storage->store(EntryFixture::withUuid(Entry::create(
                'cn=sub' . $i . ',ou=groups,dc=foo,dc=bar',
                ['objectClass' => ['groupOfNames'], 'cn' => ['sub' . $i], 'member' => [self::ALICE]],
            )));
        }
        $this->storage->store(EntryFixture::withUuid(Entry::create(
            self::WIDE,
            ['objectClass' => ['groupOfNames'], 'cn' => ['wide'], 'member' => $members],
        )));
        $this->storage->store(EntryFixture::withUuid(Entry::create(
            'cn=sub149,ou=groups,dc=foo,dc=bar',
            ['objectClass' => ['groupOfNames'], 'cn' => ['sub149'], 'member' => [self::TEAM]],
        )));

        $watched = $this->close(new CredentialPolicy(denyGroups: [new Dn(self::WIDE)]));

        self::assertSame(
            [true, true, true],
            [
                $watched->isWatched($this->uuidOf('cn=sub0,ou=groups,dc=foo,dc=bar')),
                $watched->isWatched($this->uuidOf('cn=sub149,ou=groups,dc=foo,dc=bar')),
                $watched->isWatched($this->uuidOf(self::TEAM)),
            ],
        );
    }

    public function test_access_control_naming_no_administrators_leaves_the_policy_groups(): void
    {
        $accessControl = new ReloadableAccessControl($this->createStub(AccessControlInterface::class));
        $subject = new GroupClosure(
            $this->backend,
            $accessControl,
            new LinkedAttributes($this->serverOptions()->getSchema()),
            new AttributeTypeSpelling($this->serverOptions()->getSchema()),
        );

        $watched = $subject->close(
            new CredentialPolicy(denyGroups: [new Dn(self::DENY)]),
            new Dn(self::BASE),
        );

        self::assertTrue($watched->isWatched($this->uuidOf(self::DENY)));
    }

    private function close(
        CredentialPolicy $policy,
        ?SubjectMatcherInterface $administrators = null,
        string $base = self::BASE,
    ): WatchedGroups {
        $accessControl = new ReloadableAccessControl(new RuleBasedAccessControl(
            AclRules::fromEmpty()->with(RulePresets::credentialProtection($administrators)),
        ));
        $accessControl->setBackend($this->backend);
        $subject = new GroupClosure(
            $this->backend,
            $accessControl,
            new LinkedAttributes($this->serverOptions()->getSchema()),
            new AttributeTypeSpelling($this->serverOptions()->getSchema()),
        );

        return $subject->close(
            $policy,
            new Dn($base),
        );
    }

    private function uuidOf(string $dn): string
    {
        return (string) EntryFixture::withUuid(Entry::create($dn))->getUuid();
    }
}
