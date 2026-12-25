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
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\Token\NodeToken;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Access\NodeWithholding;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

final class NodeWithholdingTest extends TestCase
{
    private NodeWithholding $subject;

    protected function setUp(): void
    {
        $this->subject = new NodeWithholding();
    }

    public function test_a_node_loses_the_state_its_binds_recorded(): void
    {
        self::assertSame(
            [
                'cn',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($this->subject->withheldFrom(
                $this->entryWithBindState('cn=node-a,' . ConfigDn::Nodes->value),
                self::readWriteNode(),
            )),
        );
    }

    public function test_a_node_named_in_another_case_loses_the_state_its_binds_recorded(): void
    {
        self::assertSame(
            [
                'cn',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($this->subject->withheldFrom(
                $this->entryWithBindState('CN=Node-A,CN=Nodes,CN=Shared'),
                self::readWriteNode(),
            )),
        );
    }

    public function test_a_node_loses_bind_state_held_under_an_option(): void
    {
        self::assertSame(
            ['cn'],
            $this->attributeNamesOf($this->subject->withheldFrom(
                Entry::create(
                    'cn=node-a,' . ConfigDn::Nodes->value,
                    [
                        'cn' => 'node-a',
                        'pwdFailureTime;x-a' => '20261212000000Z',
                    ],
                ),
                self::readWriteNode(),
            )),
        );
    }

    public function test_a_read_only_node_is_not_sent_the_credentials_of_a_node(): void
    {
        self::assertSame(
            [
                'cn',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($this->subject->withheldFrom(
                $this->entryWithCredentials(),
                self::readOnlyNode(),
            )),
        );
    }

    public function test_a_read_write_node_is_sent_the_credentials_of_a_node(): void
    {
        self::assertSame(
            [
                'cn',
                'userPassword',
                'userPassword',
                'pwdHistory',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($this->subject->withheldFrom(
                $this->entryWithCredentials(),
                self::readWriteNode(),
            )),
        );
    }

    public function test_an_identity_other_than_a_node_is_not_sent_the_credentials_of_a_node(): void
    {
        self::assertSame(
            [
                'cn',
                'pwdChangedTime',
            ],
            $this->attributeNamesOf($this->subject->withheldFrom(
                $this->entryWithCredentials(),
                $this->createStub(TokenInterface::class),
            )),
        );
    }

    public function test_an_entry_outside_the_node_registry_keeps_its_credentials(): void
    {
        $entry = Entry::create(
            'cn=user,dc=example,dc=com',
            [
                'cn' => 'user',
                'userPassword' => NodeFixture::PASSWORD_HASH,
            ],
        );

        self::assertSame(
            $entry,
            $this->subject->withheldFrom(
                $entry,
                self::readOnlyNode(),
            ),
        );
    }

    public function test_a_filter_on_the_rest_of_an_entry_does_not_name_what_a_node_is_not_sent(): void
    {
        self::assertFalse($this->subject->isNamedBy(
            Filters::and(
                Filters::present('objectClass'),
                Filters::equal(
                    'pwdChangedTime',
                    '20261201000000Z',
                ),
            ),
            self::readOnlyNode(),
        ));
    }

    public function test_a_filter_whose_attributes_are_unknown_may_name_what_a_node_is_not_sent(): void
    {
        self::assertTrue($this->subject->isNamedBy(
            Filters::extensible(
                null,
                'node-a',
                '2.5.13.2',
            ),
            self::readWriteNode(),
        ));
    }

    public function test_a_filter_on_bind_state_names_what_a_read_write_node_is_not_sent(): void
    {
        self::assertTrue($this->subject->isNamedBy(
            Filters::present('pwdFailureTime'),
            self::readWriteNode(),
        ));
    }

    public function test_a_filter_on_credentials_names_what_only_a_read_only_node_is_not_sent(): void
    {
        $filter = Filters::present('USERPASSWORD;x-a');

        self::assertSame(
            [
                true,
                false,
            ],
            [
                $this->subject->isNamedBy(
                    $filter,
                    self::readOnlyNode(),
                ),
                $this->subject->isNamedBy(
                    $filter,
                    self::readWriteNode(),
                ),
            ],
        );
    }

    public function test_an_entry_outside_the_node_registry_keeps_the_state_its_binds_recorded(): void
    {
        $entry = $this->entryWithBindState('cn=user,dc=example,dc=com');

        self::assertSame(
            $entry,
            $this->subject->withheldFrom(
                $entry,
                self::readWriteNode(),
            ),
        );
    }

    public function test_a_node_without_anything_withheld_is_returned_as_is(): void
    {
        $entry = Entry::create(
            'cn=node-a,' . ConfigDn::Nodes->value,
            ['cn' => 'node-a'],
        );

        self::assertSame(
            $entry,
            $this->subject->withheldFrom(
                $entry,
                self::readOnlyNode(),
            ),
        );
    }

    private static function readOnlyNode(): NodeToken
    {
        return NodeFixture::token(NodeFixture::entry());
    }

    private static function readWriteNode(): NodeToken
    {
        return NodeFixture::token(NodeFixture::entry(
            'edge1',
            NodeRole::ReadWrite,
        ));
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
                'freeDSxNodeBindMechanism' => 'SCRAM-SHA-256',
            ],
        );
    }

    private function entryWithCredentials(): Entry
    {
        return Entry::create(
            'cn=node-a,' . ConfigDn::Nodes->value,
            [
                'cn' => 'node-a',
                'userPassword' => NodeFixture::PASSWORD_HASH,
                'userPassword;x-a' => NodeFixture::OTHER_PASSWORD_HASH,
                'pwdHistory' => '20261201000000Z#1.3.6.1.4.1.1466.115.121.1.40#4#{SSHA}x',
                'pwdChangedTime' => '20261201000000Z',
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
