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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Storage\Link;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\LinkedValueLookupInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Filter\CompareEvaluator;
use FreeDSx\Ldap\Server\Backend\Storage\Link\GroupMembership;
use FreeDSx\Ldap\Server\Backend\Storage\Schema\LinkedAttributes;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

use function sprintf;

final class GroupMembershipTest extends TestCase
{
    use ServerContainerTrait;

    private const USER = 'cn=user,dc=foo,dc=bar';

    private const SOMEONE = 'cn=someone,dc=foo,dc=bar';

    public function test_a_direct_member_is_a_member(): void
    {
        self::assertTrue($this->isMember(
            'cn=g1,dc=foo,dc=bar',
            [
                $this->group(
                    'g1',
                    self::USER,
                ),
            ],
        ));
    }

    public function test_a_member_of_a_nested_group_is_a_member(): void
    {
        self::assertTrue($this->isMember(
            'cn=outer,dc=foo,dc=bar',
            [
                $this->group(
                    'inner',
                    self::USER,
                ),
                $this->group(
                    'middle',
                    'cn=inner,dc=foo,dc=bar',
                ),
                $this->group(
                    'outer',
                    'cn=middle,dc=foo,dc=bar',
                ),
            ],
        ));
    }

    public function test_a_member_nested_fifteen_levels_deep_is_still_a_member(): void
    {
        $groups = [
            $this->group(
                'g0',
                self::USER,
            ),
        ];

        for ($level = 1; $level <= 15; $level++) {
            $groups[] = $this->group(
                'g' . $level,
                $this->dnOf('g' . ($level - 1)),
            );
        }

        self::assertTrue($this->isMember(
            'cn=g15,dc=foo,dc=bar',
            $groups,
        ));
    }

    public function test_an_entry_in_neither_the_group_nor_a_nested_group_is_not_a_member(): void
    {
        self::assertFalse($this->isMember(
            'cn=outer,dc=foo,dc=bar',
            [
                $this->group(
                    'other',
                    self::USER,
                ),
                $this->group(
                    'inner',
                    self::SOMEONE,
                ),
                $this->group(
                    'outer',
                    'cn=inner,dc=foo,dc=bar',
                ),
            ],
        ));
    }

    public function test_groups_nested_in_each_other_end_the_walk_without_a_match(): void
    {
        self::assertFalse($this->isMember(
            'cn=elsewhere,dc=foo,dc=bar',
            [
                $this->group(
                    'elsewhere',
                    self::SOMEONE,
                ),
                ...$this->cycle(),
            ],
        ));
    }

    public function test_a_member_reached_through_groups_nested_in_each_other_is_a_member(): void
    {
        self::assertTrue($this->isMember(
            'cn=b,dc=foo,dc=bar',
            $this->cycle(),
        ));
    }

    public function test_each_group_on_a_cycle_is_read_once(): void
    {
        $links = $this->createMock(LinkedValueLookupInterface::class);
        $links
            ->expects(self::exactly(3))
            ->method('linkValues')
            ->willReturnCallback(static fn(
                Dn $owner,
                string $attribute,
            ): array => match ($owner->toString()) {
                self::USER => ['cn=a,dc=foo,dc=bar'],
                'cn=a,dc=foo,dc=bar' => ['cn=b,dc=foo,dc=bar'],
                default => ['cn=a,dc=foo,dc=bar'],
            });
        $membership = new GroupMembership(
            $links,
            $this->fromContainer(LinkedAttributes::class)->backlinks(),
            $this->fromContainer(CompareEvaluator::class),
        );

        self::assertFalse($membership->isMember(
            new Dn(self::USER),
            Entry::create('cn=elsewhere,dc=foo,dc=bar'),
            'member',
        ));
    }

    public function test_a_member_held_only_under_a_tagged_member_value_is_a_member(): void
    {
        self::assertTrue($this->isMember(
            'cn=g1,dc=foo,dc=bar',
            [
                Entry::create(
                    'cn=g1,dc=foo,dc=bar',
                    ['objectClass' => ['groupOfNames'], 'cn' => ['g1'], 'member;lang-en' => [self::USER]],
                ),
            ],
        ));
    }

    public function test_a_direct_member_through_an_attribute_without_a_back_link_is_a_member(): void
    {
        self::assertTrue($this->isMember(
            'cn=g1,dc=foo,dc=bar',
            [
                $this->uniqueGroup(
                    'g1',
                    self::USER,
                ),
            ],
            'uniqueMember',
        ));
    }

    public function test_a_nested_member_through_an_attribute_without_a_back_link_is_not_a_member(): void
    {
        self::assertFalse($this->isMember(
            'cn=outer,dc=foo,dc=bar',
            [
                $this->uniqueGroup(
                    'inner',
                    self::USER,
                ),
                $this->uniqueGroup(
                    'outer',
                    'cn=inner,dc=foo,dc=bar',
                ),
            ],
            'uniqueMember',
        ));
    }

    /**
     * @param list<Entry> $groups Stored in order, a later entry with the same DN replacing an earlier one.
     */
    private function isMember(
        string $groupDn,
        array $groups,
        string $memberAttribute = 'member',
    ): bool {
        $storage = EntryFixture::inMemoryStorage(
            Entry::create(
                'dc=foo,dc=bar',
                ['objectClass' => ['domain'], 'dc' => ['foo']],
            ),
            $this->person('user'),
            $this->person('someone'),
            ...$groups,
        );
        $group = $storage->find(new Dn($groupDn));
        self::assertNotNull($group);

        return $this->fromContainer(
            GroupMembership::class,
            [InMemoryStorage::class => $storage],
        )->isMember(
            new Dn(self::USER),
            $group,
            $memberAttribute,
        );
    }

    /**
     * Groups a and b, each nested in the other, with cn=user in a; b is stored empty first for a to link to.
     *
     * @return list<Entry>
     */
    private function cycle(): array
    {
        return [
            $this->group('b'),
            $this->group(
                'a',
                self::USER,
                'cn=b,dc=foo,dc=bar',
            ),
            $this->group(
                'b',
                'cn=a,dc=foo,dc=bar',
            ),
        ];
    }

    private function person(string $cn): Entry
    {
        return Entry::create(
            $this->dnOf($cn),
            ['objectClass' => ['person'], 'cn' => [$cn], 'sn' => [$cn]],
        );
    }

    private function group(
        string $cn,
        string ...$members,
    ): Entry {
        return Entry::create(
            $this->dnOf($cn),
            ['objectClass' => ['groupOfNames'], 'cn' => [$cn], 'member' => $members],
        );
    }

    private function uniqueGroup(
        string $cn,
        string ...$members,
    ): Entry {
        return Entry::create(
            $this->dnOf($cn),
            ['objectClass' => ['groupOfUniqueNames'], 'cn' => [$cn], 'uniqueMember' => $members],
        );
    }

    private function dnOf(string $cn): string
    {
        return sprintf(
            'cn=%s,dc=foo,dc=bar',
            $cn,
        );
    }
}
