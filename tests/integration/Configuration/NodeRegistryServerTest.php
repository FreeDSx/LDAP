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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\PlainOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;

/**
 * Registers the servers of a topology with a provider, which only its manager may do.
 */
final class NodeRegistryServerTest extends ServerTestCase
{
    private const NODES_DN = 'cn=nodes,cn=shared,cn=config';

    private const NODE_DN = 'cn=edge1,' . self::NODES_DN;

    private const PROVIDER_DN = 'cn=' . SyncOptionGroup::PROVIDER_ID . ',' . self::NODES_DN;

    private const PASSWORD = 'a-node-secret';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--sasl',
                '--manager',
            ],
        );
    }

    public function test_the_provider_is_registered_as_a_read_write_node(): void
    {
        self::assertSame(
            ['read-write'],
            $this->read(self::PROVIDER_DN)?->get('freeDSxNodeRole')?->getValues(),
        );
    }

    public function test_the_manager_registers_a_node_whose_password_is_stored_hashed(): void
    {
        $this->register(self::NODE_DN);

        $node = $this->read(self::NODE_DN);
        self::assertSame(
            ['read-only'],
            $node?->get('freeDSxNodeRole')?->getValues(),
        );
        self::assertMatchesRegularExpression(
            '/^\{[A-Z0-9]+\}/',
            (string) $node->get('userPassword')?->firstValue(),
        );
    }

    public function test_registering_a_name_that_differs_only_in_case_is_refused(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ENTRY_ALREADY_EXISTS);

        $this->register('cn=EDGE1,' . self::NODES_DN);
    }

    public function test_registering_a_node_under_an_unknown_role_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->register(
            self::NODE_DN,
            'primary',
        );
    }

    public function test_an_identity_other_than_the_manager_cannot_register_a_node(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->ldapClient()->create(self::node(
            self::NODE_DN,
            'read-only',
        ));
    }

    public function test_the_manager_changes_the_password_of_a_node(): void
    {
        $this->register(self::NODE_DN);
        $before = $this->read(self::NODE_DN)?->get('userPassword')?->firstValue();

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(new PasswordModifyRequest(
            self::NODE_DN,
            null,
            'another-node-secret',
        )));

        self::assertNotSame(
            $before,
            $this->read(self::NODE_DN)?->get('userPassword')?->firstValue(),
        );
    }

    public function test_changing_the_password_of_a_node_to_an_unsalted_hash_is_refused(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::replace(
                'userPassword',
                '{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=',
            ),
        )));
    }

    public function test_the_node_policy_cannot_be_tuned_to_lock_a_node_out(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            'cn=nodes,cn=system policies,cn=config',
            Change::replace(
                'pwdLockout',
                'TRUE',
            ),
        )));
    }

    public function test_the_role_of_a_registered_node_is_fixed(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::replace(
                'freeDSxNodeRole',
                'read-write',
            ),
        )));
    }

    public function test_the_manager_removes_a_node(): void
    {
        $this->register(self::NODE_DN);

        $this->asManager(static fn(LdapClient $manager) => $manager->delete(self::NODE_DN));

        self::assertNull($this->read(self::NODE_DN));
    }

    /**
     * @param list<Control> $controls
     */
    #[DataProvider('deleteControlProvider')]
    public function test_the_provider_cannot_be_removed_from_its_own_topology(array $controls): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->asManager(static fn(LdapClient $manager) => $manager->delete(
            self::PROVIDER_DN,
            ...$controls,
        ));
    }

    /**
     * @return iterable<string, array{list<Control>}>
     */
    public static function deleteControlProvider(): iterable
    {
        yield 'a plain delete' => [[]];
        yield 'a subtree delete' => [[Controls::subtreeDelete()]];
    }

    public function test_the_manager_removes_a_node_with_the_subtree_control(): void
    {
        $this->register(self::NODE_DN);

        $this->asManager(static fn(LdapClient $manager) => $manager->delete(
            self::NODE_DN,
            Controls::subtreeDelete(),
        ));

        self::assertNull($this->read(self::NODE_DN));
    }

    public function test_a_node_cannot_simple_bind_with_its_password(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->ldapClient()->bind(
            self::NODE_DN,
            self::PASSWORD,
        );
    }

    public function test_the_right_password_of_a_node_is_counted_as_a_failure_like_a_wrong_one(): void
    {
        $this->register(self::NODE_DN);

        try {
            $this->buildClient('tcp')->bind(
                self::NODE_DN,
                self::PASSWORD,
            );
            self::fail('A node should not have been able to bind.');
        } catch (BindException) {
        }
        $node = $this->asManager(static fn(LdapClient $manager): ?Entry => $manager->read(
            self::NODE_DN,
            [
                'pwdFailureTime',
                'pwdLastSuccess',
            ],
        ));

        self::assertSame(
            [1, null],
            [
                $node?->get('pwdFailureTime')?->count(),
                $node?->get('pwdLastSuccess'),
            ],
        );
    }

    public function test_a_node_cannot_sasl_bind_with_its_password(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->ldapClient()->bindSasl(
            (new PlainOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::PASSWORD),
            MechanismName::PLAIN,
        );
    }

    public function test_not_even_the_manager_may_act_as_a_node(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(
            Operations::whoami(),
            Controls::proxyAuthorization(AuthzId::fromString('dn:' . self::NODE_DN)),
        ));
    }

    private function register(
        string $dn,
        string $role = 'read-only',
    ): void {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(self::node(
            $dn,
            $role,
        )));
    }

    private function read(string $dn): ?Entry
    {
        return $this->asManager(static fn(LdapClient $manager): ?Entry => $manager->read($dn));
    }

    private static function node(
        string $dn,
        string $role,
    ): Entry {
        return Entry::fromArray(
            $dn,
            [
                'objectClass' => ['freeDSxNode'],
                'freeDSxNodeRole' => [$role],
                'userPassword' => [self::PASSWORD],
            ],
        );
    }
}
