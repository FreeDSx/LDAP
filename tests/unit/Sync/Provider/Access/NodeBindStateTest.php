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

use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Sync\Provider\Access\NodeBindState;
use PHPUnit\Framework\TestCase;

final class NodeBindStateTest extends TestCase
{
    private NodeBindState $subject;

    protected function setUp(): void
    {
        $this->subject = new NodeBindState();
    }

    public function test_a_node_loses_the_state_its_binds_recorded(): void
    {
        self::assertSame(
            [
                'cn',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($this->subject->withheldFrom($this->entryWithBindState(
                'cn=node-a,' . ConfigDn::Nodes->value,
            ))),
        );
    }

    public function test_a_node_named_in_another_case_loses_the_state_its_binds_recorded(): void
    {
        self::assertSame(
            [
                'cn',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($this->subject->withheldFrom($this->entryWithBindState(
                'CN=Node-A,CN=Nodes,CN=Shared',
            ))),
        );
    }

    public function test_a_node_loses_bind_state_held_under_an_option(): void
    {
        self::assertSame(
            ['cn'],
            $this->attributeNamesOf($this->subject->withheldFrom(Entry::create(
                'cn=node-a,' . ConfigDn::Nodes->value,
                [
                    'cn' => 'node-a',
                    'pwdFailureTime;x-a' => '20261212000000Z',
                ],
            ))),
        );
    }

    public function test_a_filter_on_the_rest_of_an_entry_does_not_name_the_bind_state(): void
    {
        self::assertFalse($this->subject->isNamedBy(Filters::and(
            Filters::present('objectClass'),
            Filters::equal(
                'pwdChangedTime',
                '20261201000000Z',
            ),
        )));
    }

    public function test_a_filter_whose_attributes_are_unknown_may_name_the_bind_state(): void
    {
        self::assertTrue($this->subject->isNamedBy(Filters::extensible(
            null,
            'node-a',
            '2.5.13.2',
        )));
    }

    public function test_an_entry_outside_the_node_registry_keeps_the_state_its_binds_recorded(): void
    {
        $entry = $this->entryWithBindState('cn=user,dc=example,dc=com');

        self::assertSame(
            $entry,
            $this->subject->withheldFrom($entry),
        );
    }

    public function test_a_node_without_bind_state_is_returned_as_is(): void
    {
        $entry = Entry::create(
            'cn=node-a,' . ConfigDn::Nodes->value,
            ['cn' => 'node-a'],
        );

        self::assertSame(
            $entry,
            $this->subject->withheldFrom($entry),
        );
    }

    private function entryWithBindState(string $dn): Entry
    {
        return Entry::create(
            $dn,
            [
                'cn' => 'node-a',
                'pwdChangedTime' => '20261201000000Z',
                'PWDFAILURETIME' => '20261212000000Z',
                'pwdAccountLockedTime' => '20261212000000Z',
                'pwdGraceUseTime' => '20261212000000Z',
                'pwdLastSuccess' => '20261212000000Z',
            ],
        );
    }

    /**
     * @return list<string>
     */
    private function attributeNamesOf(Entry $entry): array
    {
        return array_values(array_map(
            static fn(Attribute $attribute): string => $attribute->getName(),
            $entry->getAttributes(),
        ));
    }
}
