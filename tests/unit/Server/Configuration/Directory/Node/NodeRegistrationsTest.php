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
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRegistrations;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class NodeRegistrationsTest extends TestCase
{
    private const NODE_DN = 'cn=edge1,cn=nodes,cn=shared,cn=config';

    private const OWN_DN = 'cn=dc1,cn=nodes,cn=shared,cn=config';

    private const SALTED = '{SSHA}MTIzNDU2Nzg5MDEyMzQ1Njc4OTBzYWx0';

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
        yield 'changing this server, whose registration stays' => [
            Operations::modify(
                self::OWN_DN,
                Change::replace(
                    'description',
                    'the provider',
                ),
            ),
        ];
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
            Operations::delete('cn=nodes,cn=shared,cn=config'),
        ];
        yield 'adding beside the container' => [
            Operations::add(Entry::create('cn=extra,cn=shared,cn=config')),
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
            'cn=LOCAL,cn=nodes,cn=shared,cn=config',
        ];
        yield 'no role' => [['freeDSxNodeRole' => []]];
        yield 'a second role under an attribute option' => [['freeDSxNodeRole;x-a' => ['read-write']]];
        yield 'the name of another node beside its own' => [['cn' => ['edge1', 'dc1']]];
        yield 'another object class' => [['objectClass' => ['top', 'person']]];
        yield 'a cleartext password' => [['userPassword' => ['secret']]];
        yield 'an unsalted password' => [['userPassword' => ['{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=']]];
        yield 'a weak password beside a strong one' => [['userPassword' => [self::SALTED, 'secret']]];
        yield 'a weak password under an attribute option' => [['userPassword;x-old' => ['secret']]];
        yield 'a name that is no node id' => [
            [],
            'cn=edge 1,cn=nodes,cn=shared,cn=config',
        ];
        yield 'a name of two values' => [
            [],
            'cn=edge1+description=x,cn=nodes,cn=shared,cn=config',
        ];
        yield 'a name under another attribute' => [
            [],
            'description=edge1,cn=nodes,cn=shared,cn=config',
        ];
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
