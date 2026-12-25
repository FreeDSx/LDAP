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

use DateTimeImmutable;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\ForwardStateException;
use FreeDSx\Ldap\Exception\ForwardStateRejectedException;
use FreeDSx\Ldap\Exception\NoticeOfDisconnectException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\Response\PasswordModifyResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward\LdapClientForwardStateSender;
use FreeDSx\Ldap\Server\Utility\Uuid;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\PlainOptions;
use FreeDSx\Sasl\Options\ScramOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

/**
 * Registers the servers of a topology with a provider, which only its manager may do.
 */
final class NodeRegistryServerTest extends ServerTestCase
{
    private const NODES_DN = ConfigDn::Nodes->value;

    private const NODE_DN = 'cn=edge1,' . self::NODES_DN;

    private const PROVIDER_DN = 'cn=' . SyncOptionGroup::PROVIDER_ID . ',' . self::NODES_DN;

    private const PASSWORD = 'a-node-secret-long-enough-for-a-node';

    private const OTHER_PASSWORD = 'another-node-secret-long-enough-for-a-node';

    private const GROUP_DN = 'cn=admins,dc=foo,dc=bar';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            [
                '--sasl',
                '--manager',
                '--grant-nodes',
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

    public function test_the_manager_registers_a_node_whose_password_is_stored_as_a_scram_verifier(): void
    {
        $this->register(self::NODE_DN);

        $node = $this->read(self::NODE_DN);
        self::assertSame(
            ['read-only'],
            $node?->get('freeDSxNodeRole')?->getValues(),
        );
        self::assertStringStartsWith(
            '{SCRAM-SHA-256}SCRAM-SHA-256$',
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

    public function test_registering_a_node_with_a_pre_hashed_password_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A node password cannot be supplied pre-hashed.');

        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::NODE_DN,
            NodeFixture::PASSWORD_HASH,
        )));
    }

    public function test_registering_a_node_with_a_password_shorter_than_a_node_secret_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A node password must be at least 32 characters.');

        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::NODE_DN,
            'a-node-secret',
        )));
    }

    public function test_a_node_binds_with_the_secret_the_server_generates_for_it(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::NODE_DN,
            null,
        )));
        $secret = $this->asManager(static function (LdapClient $manager): string {
            $response = $manager->sendAndReceive(new PasswordModifyRequest(
                self::NODE_DN,
                null,
                null,
            ))->getResponse();

            return $response instanceof PasswordModifyResponse
                ? (string) $response->getGeneratedPassword()
                : '';
        });

        $this->ldapClient()->bind(
            self::NODE_DN,
            $secret,
        );

        self::assertSame(
            [
                64,
                'dn:' . self::NODE_DN,
            ],
            [
                strlen($secret),
                $this->ldapClient()->whoami(),
            ],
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

        $this->ldapClient()->create(NodeFixture::registration(
            self::NODE_DN,
            self::PASSWORD,
        ));
    }

    public function test_the_manager_changes_the_password_of_a_node(): void
    {
        $this->register(self::NODE_DN);
        $before = $this->read(self::NODE_DN)?->get('userPassword')?->firstValue();

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(new PasswordModifyRequest(
            self::NODE_DN,
            null,
            self::OTHER_PASSWORD,
        )));

        self::assertNotSame(
            $before,
            $this->read(self::NODE_DN)?->get('userPassword')?->firstValue(),
        );
    }

    public function test_changing_the_password_of_a_node_to_a_pre_hashed_value_is_refused(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A node password cannot be supplied pre-hashed.');

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::replace(
                'userPassword',
                NodeFixture::PASSWORD_HASH,
            ),
        )));
    }

    public function test_changing_the_password_of_a_node_to_one_shorter_than_a_node_secret_is_refused(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A node password must be at least 32 characters.');

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::replace(
                'userPassword',
                'a-node-secret',
            ),
        )));
    }

    #[DataProvider('lockingNodePolicySettingProvider')]
    public function test_the_node_policy_cannot_be_tuned_to_lock_a_node_out(
        string $attribute,
        string $value,
    ): void {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::NodePolicy->value,
            Change::replace(
                $attribute,
                $value,
            ),
        )));
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function lockingNodePolicySettingProvider(): iterable
    {
        yield 'lockout' => [
            'pwdLockout',
            'TRUE',
        ];
        yield 'a forced change' => [
            'pwdMustChange',
            'TRUE',
        ];
        yield 'expiry' => [
            'pwdMaxAge',
            '2',
        ];
        yield 'an idle lockout' => [
            'pwdMaxIdle',
            '2',
        ];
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

    public function test_the_manager_sets_the_credential_policy_of_a_read_only_node(): void
    {
        $this->register(self::NODE_DN);

        $this->setPolicy(
            self::NODE_DN,
            'freeDSxCredentialDenyGroup',
        );

        self::assertSame(
            [self::GROUP_DN],
            $this->read(self::NODE_DN)?->get('freeDSxCredentialDenyGroup')?->getValues(),
        );
    }

    public function test_a_credential_policy_on_a_read_write_node_is_refused(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('Only a read-only node can hold a credential policy.');

        $this->setPolicy(
            self::PROVIDER_DN,
            'freeDSxCredentialAllowGroup',
        );
    }

    public function test_a_credential_policy_under_an_attribute_option_is_refused(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A credential policy attribute cannot carry options.');

        $this->setPolicy(
            self::NODE_DN,
            'freeDSxCredentialDenyGroup;x-a',
        );
    }

    public function test_a_bound_node_stays_bound_when_its_credential_policy_changes(): void
    {
        $this->register(self::NODE_DN);
        $this->ldapClient()->bind(
            self::NODE_DN,
            self::PASSWORD,
        );

        $this->setPolicy(
            self::NODE_DN,
            'freeDSxCredentialAllowSubtree',
        );

        self::assertSame(
            'dn:' . self::NODE_DN,
            $this->ldapClient()->whoami(),
        );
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

    /**
     * @param callable(LdapClient): mixed $bind
     */
    #[DataProvider('nodeBindProvider')]
    public function test_a_disabled_node_is_refused_until_the_manager_enables_it_again(callable $bind): void
    {
        $this->register(self::NODE_DN);
        $this->asManager(self::disable(self::NODE_DN));

        try {
            $bind($this->ldapClient());
            self::fail('The bind of a disabled node should have been refused.');
        } catch (BindException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::reset(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME),
        )));
        $bind($this->ldapClient());

        self::assertSame(
            'dn:' . self::NODE_DN,
            $this->ldapClient()->whoami(),
        );
    }

    /**
     * @return iterable<string, array{callable(LdapClient): mixed}>
     */
    public static function nodeBindProvider(): iterable
    {
        yield 'a simple bind' => [static fn(LdapClient $client) => $client->bind(
            self::NODE_DN,
            self::PASSWORD,
        )];
        yield 'a SCRAM bind' => [static fn(LdapClient $client) => $client->bindSasl(
            (new ScramOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::PASSWORD),
            MechanismName::SCRAM_SHA256,
        )];
    }

    public function test_a_node_cannot_be_locked_until_a_time(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                '20990101000000Z',
            ),
        )));
    }

    public function test_the_provider_cannot_disable_its_own_registration(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->asManager(self::disable(self::PROVIDER_DN));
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

    public function test_a_node_simple_binds_with_its_password(): void
    {
        $this->register(self::NODE_DN);

        $this->ldapClient()->bind(
            self::NODE_DN,
            self::PASSWORD,
        );

        self::assertSame(
            'dn:' . self::NODE_DN,
            $this->ldapClient()->whoami(),
        );
    }

    public function test_a_node_sasl_binds_with_its_password(): void
    {
        $this->register(self::NODE_DN);

        $this->ldapClient()->bindSasl(
            (new PlainOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::PASSWORD),
            MechanismName::PLAIN,
        );

        self::assertSame(
            'dn:' . self::NODE_DN,
            $this->ldapClient()->whoami(),
        );
    }

    public function test_a_node_scram_binds_with_its_password(): void
    {
        $this->register(self::NODE_DN);

        $this->ldapClient()->bindSasl(
            (new ScramOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::PASSWORD),
            MechanismName::SCRAM_SHA256,
        );

        self::assertSame(
            'dn:' . self::NODE_DN,
            $this->ldapClient()->whoami(),
        );
    }

    public function test_a_mechanism_a_node_last_bound_with_stays_allowed_until_the_node_binds_another_way(): void
    {
        $this->register(self::NODE_DN);
        $this->buildClient('tcp')->bindSasl(
            (new PlainOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::PASSWORD),
            MechanismName::PLAIN,
        );

        $recorded = $this->recordedMechanism();
        $refusedCode = $this->turnOffPlain();
        $this->buildClient('tcp')->bind(
            self::NODE_DN,
            self::PASSWORD,
        );

        self::assertSame(
            [
                'recorded' => 'PLAIN',
                'while the node uses it' => ResultCode::UNWILLING_TO_PERFORM,
                'recorded after a simple bind' => null,
                'once it does not' => null,
            ],
            [
                'recorded' => $recorded,
                'while the node uses it' => $refusedCode,
                'recorded after a simple bind' => $this->recordedMechanism(),
                'once it does not' => $this->turnOffPlain(),
            ],
        );
    }

    public function test_a_mechanism_a_removed_node_bound_with_can_be_turned_off(): void
    {
        $this->register(self::NODE_DN);
        $this->buildClient('tcp')->bindSasl(
            (new PlainOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::PASSWORD),
            MechanismName::PLAIN,
        );
        $this->asManager(static fn(LdapClient $manager) => $manager->delete(self::NODE_DN));

        self::assertNull($this->turnOffPlain());
    }

    public function test_another_mechanism_can_be_allowed_after_a_node_binds_with_one_already_turned_off(): void
    {
        $this->register(self::NODE_DN);
        $openedBefore = $this->buildClient('tcp');
        $openedBefore->read('');
        $this->turnOffPlain();
        $openedBefore->bindSasl(
            (new PlainOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::PASSWORD),
            MechanismName::PLAIN,
        );

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Auth->value,
            Change::add(
                'freeDSxAuthSaslMechanism',
                'SCRAM-SHA-512',
            ),
        )));

        self::assertSame(
            [
                'PLAIN',
                true,
            ],
            [
                $this->recordedMechanism(),
                $this->asManager(static fn(LdapClient $manager): bool => $manager->read(
                    ConfigDn::Auth->value,
                    ['freeDSxAuthSaslMechanism'],
                )?->get('freeDSxAuthSaslMechanism')?->has('SCRAM-SHA-512') === true),
            ],
        );
    }

    public function test_not_even_the_manager_may_write_the_mechanism_a_node_bound_with(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::replace(
                'freeDSxNodeBindMechanism',
                'PLAIN',
            ),
        )));
    }

    public function test_a_node_cannot_be_registered_with_a_mechanism_it_never_bound_with(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->asManager(static fn(LdapClient $manager) => $manager->create(
            NodeFixture::registration(
                self::NODE_DN,
                self::PASSWORD,
            )->set(
                'freeDSxNodeBindMechanism',
                'PLAIN',
            ),
        ));
    }

    public function test_a_wrong_password_for_a_node_is_refused(): void
    {
        $this->register(self::NODE_DN);

        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->ldapClient()->bind(
            self::NODE_DN,
            'not-the-password',
        );
    }

    /**
     * @param callable(LdapClient): mixed $write
     */
    #[DataProvider('nodeWriteProvider')]
    public function test_a_node_cannot_write_where_it_is_granted_to(callable $write): void
    {
        $this->register(self::NODE_DN);
        $this->ldapClient()->bind(
            self::NODE_DN,
            self::PASSWORD,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $write($this->ldapClient());
    }

    /**
     * @return iterable<string, array{callable(LdapClient): mixed}>
     */
    public static function nodeWriteProvider(): iterable
    {
        yield 'a modify' => [static fn(LdapClient $node) => $node->sendAndReceive(Operations::modify(
            'cn=user,dc=foo,dc=bar',
            Change::replace(
                'description',
                'changed',
            ),
        ))];
        yield 'an add' => [static fn(LdapClient $node) => $node->create(Entry::fromArray(
            'cn=added,dc=foo,dc=bar',
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'added',
                'sn' => 'Added',
            ],
        ))];
        yield 'a delete' => [static fn(LdapClient $node) => $node->delete('cn=user,dc=foo,dc=bar')];
    }

    public function test_a_node_cannot_act_as_another_identity_where_it_is_granted_to(): void
    {
        $this->register(self::NODE_DN);
        $this->ldapClient()->bind(
            self::NODE_DN,
            self::PASSWORD,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::AUTHORIZATION_DENIED);

        $this->ldapClient()->sendAndReceive(
            Operations::whoami(),
            Controls::proxyAuthorization(AuthzId::fromString('dn:cn=user,dc=foo,dc=bar')),
        );
    }

    /**
     * @param callable(LdapClient): mixed $change
     */
    #[DataProvider('registrationChangeProvider')]
    public function test_the_session_of_a_bound_node_ends_once_its_registration_changes(callable $change): void
    {
        $this->register(self::NODE_DN);
        $this->ldapClient()->bind(
            self::NODE_DN,
            self::PASSWORD,
        );

        $this->asManager($change);

        $this->expectException(NoticeOfDisconnectException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->ldapClient()->whoami();
    }

    /**
     * @return iterable<string, array{callable(LdapClient): mixed}>
     */
    public static function registrationChangeProvider(): iterable
    {
        yield 'removed' => [static fn(LdapClient $manager) => $manager->delete(self::NODE_DN)];
        yield 'disabled' => [self::disable(self::NODE_DN)];
        yield 'given another password' => [static fn(LdapClient $manager) => $manager->sendAndReceive(
            new PasswordModifyRequest(
                self::NODE_DN,
                null,
                self::OTHER_PASSWORD,
            ),
        )];
        yield 'left with no password' => [static fn(LdapClient $manager) => $manager->sendAndReceive(
            Operations::modify(
                self::NODE_DN,
                Change::reset('userPassword'),
            ),
        )];
    }

    public function test_a_node_the_manager_asked_changes_its_password_and_its_session_ends(): void
    {
        $this->register(self::NODE_DN);
        $this->requestRotation();
        $node = $this->protectedNode();
        self::changeOwnPassword($node);

        try {
            $node->whoami();
            self::fail('The session of a node whose password changed should have ended.');
        } catch (NoticeOfDisconnectException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }

        self::assertFalse($this->read(self::NODE_DN)?->has('freeDSxNodeRotationRequested'));
    }

    public function test_only_the_new_password_binds_once_a_node_has_changed_it(): void
    {
        $this->register(self::NODE_DN);
        $this->requestRotation();
        self::changeOwnPassword($this->protectedNode());

        try {
            $this->ldapClient()->bind(
                self::NODE_DN,
                self::PASSWORD,
            );
            self::fail('The password the node replaced should have been refused.');
        } catch (BindException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
        $this->ldapClient()->bindSasl(
            (new ScramOptions())
                ->setUsername(self::NODE_DN)
                ->setPassword(self::OTHER_PASSWORD),
            MechanismName::SCRAM_SHA256,
        );

        self::assertSame(
            'dn:' . self::NODE_DN,
            $this->ldapClient()->whoami(),
        );
    }

    public function test_a_node_changes_its_password_only_once_for_each_request(): void
    {
        $this->register(self::NODE_DN);
        $this->requestRotation();
        self::changeOwnPassword($this->protectedNode());
        $node = $this->protectedNode(self::OTHER_PASSWORD);

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        self::changeOwnPassword($node);
    }

    public function test_a_node_the_manager_did_not_ask_cannot_change_its_password(): void
    {
        $this->register(self::NODE_DN);
        $node = $this->protectedNode();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        self::changeOwnPassword($node);
    }

    public function test_a_node_cannot_change_the_password_of_an_entry_it_is_granted_to(): void
    {
        $this->register(self::NODE_DN);
        $this->requestRotation();
        $node = $this->protectedNode();

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $node->sendAndReceive(new PasswordModifyRequest(
            'cn=user,dc=foo,dc=bar',
            null,
            self::OTHER_PASSWORD,
        ));
    }

    public function test_a_node_cannot_change_its_password_over_an_unprotected_connection(): void
    {
        $this->register(self::NODE_DN);
        $this->requestRotation();
        $this->ldapClient()->bind(
            self::NODE_DN,
            self::PASSWORD,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONFIDENTIALITY_REQUIRED);

        self::changeOwnPassword($this->ldapClient());
    }

    public function test_the_node_policy_rules_for_an_own_change_do_not_hold_a_node_back(): void
    {
        $this->register(self::NODE_DN);
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::NodePolicy->value,
            Change::replace(
                'pwdSafeModify',
                'TRUE',
            ),
            Change::replace(
                'pwdMinAge',
                '86400',
            ),
        )));
        $this->requestRotation();

        self::changeOwnPassword($this->protectedNode());

        self::assertSame(
            'dn:' . self::NODE_DN,
            $this->protectedNode(self::OTHER_PASSWORD)->whoami(),
        );
    }

    public function test_not_even_the_manager_may_forward_password_policy_state(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(
            new ForwardPasswordPolicyStateRequest(
                Uuid::v4(),
                [new DateTimeImmutable('-1 second')],
            ),
        ));
    }

    public function test_a_node_refused_its_first_forward_forwards_again_after_its_password_changes(): void
    {
        $this->register(self::NODE_DN);
        $password = self::PASSWORD;
        $connections = $this->createStub(PrimaryConnectionFactory::class);
        $connections
            ->method('connectLdapClient')
            ->willReturnCallback(function () use (&$password): LdapClient {
                return $this->protectedNode($password);
            });
        $sender = new LdapClientForwardStateSender($connections);
        $outcomes = [self::forwardOutcome(
            $sender,
            '+1 hour',
        )];

        $password = self::OTHER_PASSWORD;
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(new PasswordModifyRequest(
            self::NODE_DN,
            null,
            self::OTHER_PASSWORD,
        )));
        $outcomes[] = self::forwardOutcome(
            $sender,
            '-1 second',
        );
        $outcomes[] = self::forwardOutcome(
            $sender,
            '-1 second',
        );
        $sender->disconnect();

        self::assertSame(
            [
                ForwardStateRejectedException::class,
                ForwardStateException::class,
                null,
            ],
            $outcomes,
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
        string $role = NodeRole::ReadOnly->value,
    ): void {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            $dn,
            self::PASSWORD,
            $role,
        )));
    }

    private function recordedMechanism(): ?string
    {
        return $this->asManager(static fn(LdapClient $manager): ?string => $manager->read(
            self::NODE_DN,
            ['freeDSxNodeBindMechanism'],
        )?->get('freeDSxNodeBindMechanism')?->firstValue());
    }

    /**
     * @return ?int the result code it was refused with, or null when it was accepted
     */
    private function turnOffPlain(): ?int
    {
        return $this->asManager(static function (LdapClient $manager): ?int {
            try {
                $manager->sendAndReceive(Operations::modify(
                    ConfigDn::Auth->value,
                    Change::delete(
                        'freeDSxAuthSaslMechanism',
                        'PLAIN',
                    ),
                ));

                return null;
            } catch (OperationException $e) {
                return $e->getCode();
            }
        });
    }

    private function requestRotation(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::NODE_DN,
            Change::replace(
                'freeDSxNodeRotationRequested',
                '20261222120000Z',
            ),
        )));
    }

    private function protectedNode(string $password = self::PASSWORD): LdapClient
    {
        $node = $this->buildClient('tcp');
        $node->startTls();
        $node->bind(
            self::NODE_DN,
            $password,
        );

        return $node;
    }

    private static function changeOwnPassword(LdapClient $node): void
    {
        $node->sendAndReceive(new PasswordModifyRequest(
            null,
            null,
            self::OTHER_PASSWORD,
        ));
    }

    /**
     * @return class-string<ForwardStateException>|null
     */
    private static function forwardOutcome(
        LdapClientForwardStateSender $sender,
        string $failedAt,
    ): ?string {
        try {
            $sender->send(new ForwardPasswordPolicyStateRequest(
                Uuid::v4(),
                [new DateTimeImmutable($failedAt)],
            ));
        } catch (ForwardStateException $e) {
            return $e::class;
        }

        return null;
    }

    private function setPolicy(
        string $dn,
        string $attribute,
    ): void {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            $dn,
            Change::add(
                $attribute,
                self::GROUP_DN,
            ),
        )));
    }

    /**
     * @return callable(LdapClient): mixed
     */
    private static function disable(string $dn): callable
    {
        return static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            $dn,
            Change::replace(
                PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME,
                PasswordPolicyOid::PERMANENT_LOCK_SENTINEL,
            ),
        ));
    }

    private function read(string $dn): ?Entry
    {
        return $this->asManager(static fn(LdapClient $manager): ?Entry => $manager->read($dn));
    }
}
