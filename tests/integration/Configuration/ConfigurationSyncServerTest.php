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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Search\Filter\FilterInterface;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeRole;
use FreeDSx\Ldap\Sync\Result\SyncEntryResult;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;

/**
 * Serves the shared configuration to registered nodes, and keeps the rest of it, and its credentials, out of sync.
 */
final class ConfigurationSyncServerTest extends ServerTestCase
{
    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const OTHER_NODE_DN = 'cn=edge2,' . ConfigDn::Nodes->value;

    private const NODE_PASSWORD = 'a-node-secret-long-enough-for-a-node';

    private const ALIAS_DN = 'cn=toconfig,dc=foo,dc=bar';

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

    #[DataProvider('nodeLocalBases')]
    public function test_a_registered_node_cannot_sync_the_configuration_a_server_keeps_for_itself(string $base): void
    {
        $this->registerNode();

        $this->assertSyncRefused(
            $this->asNode(),
            $base,
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }

    #[DataProvider('serverConfigurationBases')]
    public function test_the_manager_cannot_sync_the_server_configuration(string $base): void
    {
        $this->assertSyncRefused(
            $this->boundAs(
                AuthOptionGroup::MANAGER_DN,
                AuthOptionGroup::MANAGER_PASSWORD,
            ),
            $base,
            ResultCode::UNWILLING_TO_PERFORM,
        );
    }

    public function test_an_identity_other_than_a_node_cannot_sync_the_shared_configuration(): void
    {
        $this->assertSyncRefused(
            $this->boundAs(
                'cn=user,dc=foo,dc=bar',
                '12345',
            ),
            ConfigDn::Shared->value,
            ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
        );
    }

    public function test_an_alias_cannot_lead_a_sync_into_the_server_configuration(): void
    {
        $this->registerNode();
        $this->asManager(static fn(LdapClient $manager) => $manager->create(Entry::fromArray(
            self::ALIAS_DN,
            [
                'objectClass' => ['top', 'alias', 'extensibleObject'],
                'cn' => 'toconfig',
                'aliasedObjectName' => ConfigDn::Root->value,
            ],
        )));

        $this->assertSyncRefused(
            $this->asNode(),
            self::ALIAS_DN,
            ResultCode::NO_SUCH_OBJECT,
            SearchRequest::DEREF_FINDING_BASE_OBJECT,
        );
    }

    public function test_a_registered_node_syncing_from_the_root_receives_no_server_configuration(): void
    {
        $this->registerNode();

        $entryDNs = array_keys($this->synced(
            $this->asNode(),
            '',
        ));

        self::assertContains(
            'dc=foo,dc=bar',
            $entryDNs,
        );
        self::assertSame(
            [],
            $this->withinConfiguration($entryDNs),
        );
    }

    public function test_a_read_only_node_syncs_the_shared_configuration_without_the_node_passwords(): void
    {
        $this->registerNode();

        $entries = $this->synced(
            $this->asNode(),
            ConfigDn::Shared->value,
        );
        $node = $entries[self::NODE_DN] ?? null;

        self::assertSame(
            [
                [],
                true,
                true,
                true,
                false,
            ],
            [
                array_values(array_filter(
                    array_keys($entries),
                    static fn(string $dn): bool => !ConfigDn::Shared->contains(new Dn($dn)),
                )),
                isset($entries[strtolower(ConfigDn::Limits->value)]),
                isset($entries[strtolower(ConfigDn::Nodes->value)]),
                $node !== null,
                $node?->getEntry()->has('userPassword'),
            ],
        );
    }

    public function test_a_read_write_node_syncs_the_shared_configuration_with_the_node_passwords(): void
    {
        $this->registerNode(NodeRole::ReadWrite);

        $node = $this->synced(
            $this->asNode(),
            ConfigDn::Shared->value,
        )[self::NODE_DN] ?? null;

        self::assertSame(
            [
                true,
                true,
            ],
            [
                $node !== null,
                $node?->getEntry()->has('userPassword'),
            ],
        );
    }

    public function test_a_read_only_node_cannot_select_the_shared_configuration_by_password(): void
    {
        $this->registerNode();
        $node = $this->asNode();
        $password = Filters::present('userPassword');

        self::assertSame(
            [
                [],
                true,
            ],
            [
                $this->synced(
                    $node,
                    ConfigDn::Shared->value,
                    filter: $password,
                ),
                isset($this->synced(
                    $node,
                    ConfigDn::Shared->value,
                    filter: Filters::not($password),
                )[self::NODE_DN]),
            ],
        );
    }

    public function test_a_node_password_changed_since_is_resumed_without_the_password(): void
    {
        $this->registerNode();
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::OTHER_NODE_DN,
            self::NODE_PASSWORD,
        )));
        $node = $this->asNode();
        $cookie = $this->cookieAfterRefresh($node);
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::OTHER_NODE_DN,
            Change::replace(
                'userPassword',
                'another-node-secret-long-enough-for-a-node',
            ),
        )));
        $changed = $this->synced(
            $node,
            ConfigDn::Shared->value,
            cookie: $cookie,
        );

        self::assertSame(
            [
                [self::OTHER_NODE_DN],
                false,
            ],
            [
                array_keys($changed),
                ($changed[self::OTHER_NODE_DN] ?? null)?->getEntry()->has('userPassword'),
            ],
        );
    }

    public function test_a_registered_node_resumes_with_the_shared_configuration_changed_since(): void
    {
        $this->registerNode();
        $node = $this->asNode();
        $cookie = $this->cookieAfterRefresh($node);
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Limits->value,
            Change::replace(
                'freeDSxLimitSize',
                '42',
            ),
        )));

        self::assertSame(
            [strtolower(ConfigDn::Limits->value)],
            array_keys($this->synced(
                $node,
                ConfigDn::Shared->value,
                cookie: $cookie,
            )),
        );
    }

    public function test_a_registered_node_resumes_with_the_nodes_added_and_removed_since(): void
    {
        $this->registerNode();
        $node = $this->asNode();
        $cookie = $this->cookieAfterRefresh($node);
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::OTHER_NODE_DN,
            self::NODE_PASSWORD,
        )));
        $added = $this->synced(
            $node,
            ConfigDn::Shared->value,
            cookie: $cookie,
        );
        $cookie = $this->cookieAfterRefresh($node);
        $this->asManager(static fn(LdapClient $manager) => $manager->delete(self::OTHER_NODE_DN));
        $removed = $this->synced(
            $node,
            ConfigDn::Shared->value,
            cookie: $cookie,
        );

        self::assertSame(
            [
                [self::OTHER_NODE_DN => true],
                [self::OTHER_NODE_DN => true],
            ],
            [
                array_map(
                    static fn(SyncEntryResult $result): bool => $result->isAdd(),
                    $added,
                ),
                array_map(
                    static fn(SyncEntryResult $result): bool => $result->isDelete(),
                    $removed,
                ),
            ],
        );
    }

    public function test_a_restart_that_changes_nothing_sends_the_nodes_nothing(): void
    {
        $this->startServer();
        $this->registerNode();
        $cookie = $this->cookieAfterRefresh($this->asNode());

        $this->startServer('--keep-db');

        self::assertSame(
            [],
            $this->synced(
                $this->asNode(),
                ConfigDn::Shared->value,
                cookie: $cookie,
            ),
        );
    }

    public function test_a_wrong_password_for_a_node_is_not_sent_to_the_nodes(): void
    {
        $this->registerNode();
        $node = $this->asNode();
        $cookie = $this->cookieAfterRefresh($node);
        $this->failToBindAs(self::NODE_DN);

        self::assertSame(
            [
                true,
                [],
            ],
            [
                $this->hasFailedBindsStored(self::NODE_DN),
                array_keys($this->synced(
                    $node,
                    ConfigDn::Shared->value,
                    cookie: $cookie,
                )),
            ],
        );
    }

    public function test_a_registered_node_cannot_select_the_shared_configuration_by_bind_state(): void
    {
        $this->registerNode();
        $node = $this->asNode();
        $this->failToBindAs(self::NODE_DN);
        $failures = Filters::present(PasswordPolicyOid::NAME_PWD_FAILURE_TIME);

        self::assertSame(
            [
                true,
                [],
                true,
            ],
            [
                $this->hasFailedBindsStored(self::NODE_DN),
                $this->synced(
                    $node,
                    ConfigDn::Shared->value,
                    filter: $failures,
                ),
                isset($this->synced(
                    $node,
                    ConfigDn::Shared->value,
                    filter: Filters::not($failures),
                )[self::NODE_DN]),
            ],
        );
    }

    public function test_a_registered_node_refreshing_receives_no_failed_binds_of_the_nodes(): void
    {
        $this->registerNode();
        $node = $this->asNode();
        $this->failToBindAs(self::NODE_DN);

        self::assertSame(
            [
                true,
                false,
            ],
            [
                $this->hasFailedBindsStored(self::NODE_DN),
                $this->synced(
                    $node,
                    ConfigDn::Shared->value,
                )[self::NODE_DN]->getEntry()->has(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
            ],
        );
    }

    public function test_a_node_changed_by_the_manager_is_resumed_without_its_failed_binds(): void
    {
        $this->registerNode();
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::OTHER_NODE_DN,
            self::NODE_PASSWORD,
        )));
        $node = $this->asNode();
        $cookie = $this->cookieAfterRefresh($node);
        $this->failToBindAs(self::OTHER_NODE_DN);
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            self::OTHER_NODE_DN,
            Change::replace(
                'description',
                'The edge server in the second rack.',
            ),
        )));
        $changed = $this->synced(
            $node,
            ConfigDn::Shared->value,
            cookie: $cookie,
        );

        self::assertSame(
            [
                true,
                [self::OTHER_NODE_DN],
                false,
            ],
            [
                $this->hasFailedBindsStored(self::OTHER_NODE_DN),
                array_keys($changed),
                $changed[self::OTHER_NODE_DN]->getEntry()->has(PasswordPolicyOid::NAME_PWD_FAILURE_TIME),
            ],
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function nodeLocalBases(): iterable
    {
        yield 'the configuration root' => [ConfigDn::Root->value];
        yield 'the manager' => [ConfigDn::Manager->value];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function serverConfigurationBases(): iterable
    {
        yield 'the configuration root' => [ConfigDn::Root->value];
        yield 'the shared subtree' => [ConfigDn::Shared->value];
    }

    private function assertSyncRefused(
        LdapClient $client,
        string $base,
        int $expectedCode,
        int $derefAliases = SearchRequest::DEREF_NEVER,
    ): void {
        $code = null;

        try {
            $this->synced(
                $client,
                $base,
                $derefAliases,
            );
        } catch (OperationException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            $expectedCode,
            $code,
        );
    }

    /**
     * Each synced result by the lower-cased DN of its entry.
     *
     * @return array<string, SyncEntryResult>
     */
    private function synced(
        LdapClient $client,
        string $base,
        int $derefAliases = SearchRequest::DEREF_NEVER,
        ?string $cookie = null,
        ?FilterInterface $filter = null,
    ): array {
        $sync = $client->syncRepl($filter);
        $sync->request()
            ->base($base)
            ->useSubtreeScope()
            ->setDereferenceAliases($derefAliases);
        $sync->useCookie($cookie);

        $results = [];
        $sync->poll(static function (SyncEntryResult $result) use (&$results): void {
            $results[strtolower($result->getEntry()->getDn()->toString())] = $result;
        });

        return $results;
    }

    private function cookieAfterRefresh(LdapClient $client): string
    {
        $cookie = null;
        $sync = $client->syncRepl();
        $sync->request()
            ->base(ConfigDn::Shared->value)
            ->useSubtreeScope();
        $sync->useCookieHandler(static function (string $value) use (&$cookie): void {
            $cookie = $value;
        });
        $sync->poll();

        self::assertNotNull($cookie);

        return $cookie;
    }

    /**
     * @param list<string> $entryDNs
     * @return list<string>
     */
    private function withinConfiguration(array $entryDNs): array
    {
        return array_values(array_filter(
            $entryDNs,
            static fn(string $dn): bool => str_ends_with(
                $dn,
                ConfigDn::Root->value,
            ),
        ));
    }

    private function hasFailedBindsStored(string $dn): bool
    {
        return $this->asManager(static fn(LdapClient $manager): bool => $manager->read(
            $dn,
            [PasswordPolicyOid::NAME_PWD_FAILURE_TIME],
        )?->has(PasswordPolicyOid::NAME_PWD_FAILURE_TIME) === true);
    }

    private function failToBindAs(string $dn): void
    {
        $code = null;

        try {
            $this->boundAs(
                $dn,
                'a-wrong-password',
            );
        } catch (BindException $e) {
            $code = $e->getCode();
        }

        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $code,
        );
    }

    private function asNode(): LdapClient
    {
        return $this->boundAs(
            self::NODE_DN,
            self::NODE_PASSWORD,
        );
    }

    private function boundAs(
        string $dn,
        string $password,
    ): LdapClient {
        $client = $this->buildClient('tcp');
        $client->bind(
            $dn,
            $password,
        );

        return $client;
    }

    private function startServer(string ...$extraArgs): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--sasl',
                '--manager',
                '--storage=sqlite',
                ...array_values($extraArgs),
            ],
        );
    }

    private function registerNode(NodeRole $role = NodeRole::ReadOnly): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            self::NODE_DN,
            self::NODE_PASSWORD,
            $role->value,
        )));
    }
}
