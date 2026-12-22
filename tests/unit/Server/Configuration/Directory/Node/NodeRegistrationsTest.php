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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Node;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRegistrations;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class NodeRegistrationsTest extends TestCase
{
    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const OWN_DN = 'cn=dc1,' . ConfigDn::Nodes->value;

    private const SALTED = '{SSHA}MTIzNDU2Nzg5MDEyMzQ1Njc4OTBzYWx0';

    private const GROUP_DN = 'cn=admins,dc=foo,dc=bar';

    private const SUBTREE_DN = 'ou=site,dc=foo,dc=bar';

    private NodeRegistrations $subject;

    protected function setUp(): void
    {
        $this->subject = new NodeRegistrations(new NodeId('DC1'));
    }

    #[DataProvider('registrationProvider')]
    public function test_a_write_managing_a_registration_is_permitted(RequestInterface $request): void
    {
        self::assertTrue($this->subject->permits($request));
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function registrationProvider(): iterable
    {
        yield 'adding a node' => [
            Operations::add(Entry::create(self::NODE_DN)),
        ];
        yield 'removing a node' => [
            Operations::delete(self::NODE_DN),
        ];
        yield 'changing its password and description' => [
            Operations::modify(
                self::NODE_DN,
                Change::replace(
                    'userPassword',
                    'secret',
                ),
                Change::replace(
                    'description',
                    'the edge',
                ),
            ),
        ];
        yield 'changing its credential policy' => [
            Operations::modify(
                self::NODE_DN,
                Change::add(
                    'freeDSxCredentialAllowGroup',
                    self::GROUP_DN,
                ),
                Change::add(
                    'freeDSxCredentialAllowSubtree',
                    self::SUBTREE_DN,
                ),
                Change::add(
                    'freeDSxCredentialDenyGroup',
                    self::GROUP_DN,
                ),
                Change::add(
                    'freeDSxCredentialDenySubtree',
                    self::SUBTREE_DN,
                ),
            ),
        ];
        yield 'changing this server, whose registration stays' => [
            Operations::modify(
                self::OWN_DN,
                Change::replace(
                    'description',
                    'the provider',
                ),
            ),
        ];
        yield 'disabling a node' => [
            Operations::modify(
                self::NODE_DN,
                Change::replace(
                    PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                    PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
                ),
            ),
        ];
        yield 'enabling a node again' => [
            Operations::modify(
                self::NODE_DN,
                Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            ),
        ];
        yield 'asking a node to change its password' => [
            Operations::modify(
                self::NODE_DN,
                Change::replace(
                    'freeDSxNodeRotationRequested',
                    '20261222120000Z',
                ),
            ),
        ];
        yield 'enabling this server again' => [
            Operations::modify(
                self::OWN_DN,
                Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
            ),
        ];
    }

    #[DataProvider('ownDisableProvider')]
    public function test_this_server_cannot_be_disabled(Change $change): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->permits(Operations::modify(
            'CN=DC1,' . ConfigDn::Nodes->value,
            $change,
        ));
    }

    /**
     * @return iterable<string, array{Change}>
     */
    public static function ownDisableProvider(): iterable
    {
        yield 'by a replace' => [Change::replace(
            PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
            PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
        )];
        yield 'by an add in another case' => [Change::add(
            'PWDACCOUNTLOCKEDTIME',
            PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
        )];
    }

    #[DataProvider('unrelatedWriteProvider')]
    public function test_a_write_anywhere_but_directly_beneath_the_container_is_not_permitted(
        RequestInterface $request,
    ): void {
        self::assertFalse($this->subject->permits($request));
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function unrelatedWriteProvider(): iterable
    {
        yield 'adding beneath a node' => [
            Operations::add(Entry::create('cn=extra,' . self::NODE_DN)),
        ];
        yield 'removing the container' => [
            Operations::delete(ConfigDn::Nodes->value),
        ];
        yield 'adding beside the container' => [
            Operations::add(Entry::create('cn=extra,cn=shared')),
        ];
        yield 'renaming a node' => [
            Operations::rename(
                self::NODE_DN,
                'cn=edge2',
            ),
        ];
        yield 'an ordinary entry' => [
            Operations::add(Entry::create('cn=user,dc=foo,dc=bar')),
        ];
    }

    #[DataProvider('fixedAttributeProvider')]
    public function test_changing_what_identifies_a_node_is_refused(string $attribute): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->permits(Operations::modify(
            self::NODE_DN,
            Change::replace(
                $attribute,
                'read-write',
            ),
        ));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function fixedAttributeProvider(): iterable
    {
        yield 'its role' => ['freeDSxNodeRole'];
        yield 'its name' => ['cn'];
        yield 'its object class' => ['objectClass'];
    }

    public function test_this_server_cannot_be_removed_however_its_name_is_cased(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->subject->permits(Operations::delete(self::OWN_DN));
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('usableEntryProvider')]
    public function test_a_usable_registration_is_valid(array $attributes): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid(self::node($attributes));
    }

    /**
     * @return iterable<string, array{array<string, list<string>>}>
     */
    public static function usableEntryProvider(): iterable
    {
        yield 'a read-only node with a salted password' => [['userPassword' => [self::SALTED]]];
        yield 'a node with no password yet' => [[]];
        yield 'a read-write node' => [['freeDSxNodeRole' => ['read-write']]];
        yield 'a read-only node with a credential policy' => [[
            'freeDSxCredentialAllowGroup' => [self::GROUP_DN],
            'freeDSxCredentialAllowSubtree' => [self::SUBTREE_DN, ''],
            'freeDSxCredentialDenyGroup' => [self::GROUP_DN],
            'freeDSxCredentialDenySubtree' => [self::SUBTREE_DN],
        ]];
        yield 'a node asked to change its password' => [['freeDSxNodeRotationRequested' => ['20261222120000Z']]];
        yield 'a read-write node whose credential policy is emptied' => [[
            'freeDSxNodeRole' => ['read-write'],
            'freeDSxCredentialDenyGroup' => [],
        ]];
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    #[DataProvider('unusableEntryProvider')]
    public function test_an_unusable_registration_is_a_constraint_violation(
        array $attributes,
        string $dn = self::NODE_DN,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertValid(self::node(
            $attributes,
            $dn,
        ));
    }

    /**
     * @return iterable<string, array{0: array<string, list<string>>, 1?: string}>
     */
    public static function unusableEntryProvider(): iterable
    {
        yield 'an unknown role' => [['freeDSxNodeRole' => ['primary']]];
        yield 'a role in another case' => [['freeDSxNodeRole' => ['Read-Only']]];
        yield 'the reserved name local' => [
            ['cn' => ['LOCAL']],
            'cn=LOCAL,' . ConfigDn::Nodes->value,
        ];
        yield 'no role' => [['freeDSxNodeRole' => []]];
        yield 'a second role under an attribute option' => [['freeDSxNodeRole;x-a' => ['read-write']]];
        yield 'the name of another node beside its own' => [['cn' => ['edge1', 'dc1']]];
        yield 'another object class' => [['objectClass' => ['top', 'person']]];
        yield 'a name that is no node id' => [
            [],
            'cn=edge 1,' . ConfigDn::Nodes->value,
        ];
        yield 'a name of two values' => [
            [],
            'cn=edge1+description=x,' . ConfigDn::Nodes->value,
        ];
        yield 'a name under another attribute' => [
            [],
            'description=edge1,' . ConfigDn::Nodes->value,
        ];
        yield 'a credential policy on a read-write node' => [[
            'freeDSxNodeRole' => ['read-write'],
            'freeDSxCredentialDenyGroup' => [self::GROUP_DN],
        ]];
        yield 'a credential policy under an attribute option' => [[
            'freeDSxCredentialDenyGroup;x-a' => [self::GROUP_DN],
        ]];
        yield 'a rotation request under an attribute option' => [[
            'freeDSxNodeRotationRequested;x-a' => ['20261222120000Z'],
        ]];
        yield 'a credential policy value that is no DN' => [['freeDSxCredentialDenySubtree' => ['admins']]];
    }

    public function test_an_entry_that_is_no_node_is_not_held_to_one(): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertValid(Entry::fromArray(
            'cn=user,dc=foo,dc=bar',
            ['userPassword' => ['secret']],
        ));
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    private static function node(
        array $attributes,
        string $dn = self::NODE_DN,
    ): Entry {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxNode'],
                'cn' => ['edge1'],
                'freeDSxNodeRole' => ['read-only'],
                ...$attributes,
            ],
        );
    }
}
