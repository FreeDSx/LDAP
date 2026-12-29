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

namespace Tests\Integration\FreeDSx\Ldap\Sync\Concern;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\AccessRuleEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\StoredRule\RuleSubjectAttributes;
use FreeDSx\Ldap\Server\Logging\NodeRefusedReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\SharedConfigNotAdoptedReason;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use FreeDSx\Sasl\Options\PlainOptions;
use FreeDSx\Sasl\Options\ScramOptions;
use Tests\Support\FreeDSx\Ldap\LdapReplicaCommand;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\AccessRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\LimitRuleFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\DataSyncRefusedScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\SilentAfterRefreshScenario;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * Which identities a replica lets bind, from registered nodes to the accounts its credential policy refuses.
 */
trait ReplicaAccessTestsTrait
{
    private const EDGE_PASSWORD = 'an-edge-secret-long-enough-for-a-node';

    private const POLICY_ACCOUNT = 'cn=user,dc=foo,dc=bar';

    private const POLICY_ACCOUNT_UID = 'user';

    private const ADMITTED_ACCOUNT = 'cn=lockme,ou=people,dc=foo,dc=bar';

    private const PROVIDER_ADMINISTRATOR = 'cn=admin,dc=foo,dc=bar';

    private const CLIENT_CERT = __DIR__ . '/../../../resources/cert/test-cases/ext-client.crt';

    private const CLIENT_KEY = __DIR__ . '/../../../resources/cert/test-cases/ext-client.key';

    public function test_a_registered_node_binds_to_the_provider_but_never_to_the_replica(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--log',
            ],
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        $node = 'cn=edge-late,' . ConfigDn::Nodes->value;
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->create(NodeFixture::registration(
            $node,
            self::EDGE_PASSWORD,
        )));

        self::assertNotNull($this->waitForReplicaConfig($node));
        $binds = [
            $this->binds(
                $this->providerClient(),
                $node,
                self::EDGE_PASSWORD,
            ),
            $this->replicaBinds(
                $node,
                self::EDGE_PASSWORD,
            ),
        ];
        $refused = ServerEvent::NodeRefused->messageTemplate();

        if (!str_contains($output, $refused)) {
            $output .= $this->waitForServerOutput($refused);
        }

        self::assertSame(
            [
                true,
                false,
                true,
            ],
            [
                ...$binds,
                str_contains(
                    $output,
                    "reason='" . NodeRefusedReason::OnReplica->value . "'",
                ),
            ],
        );
    }

    public function test_a_replica_answers_an_accounts_bind_unavailable_until_its_data_sync_completes(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . DataSyncRefusedScenario::class,
            ],
        );
        $this->waitForReplicaServing();
        $refused = $this->resultCodeOf(fn(LdapClient $client) => $client->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        ));
        $manager = $this->resultCodeOf(fn(LdapClient $client) => $client->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        ));

        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . SilentAfterRefreshScenario::class,
                '--keep-db',
            ],
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();

        // Once ready, the bind is decided, and refused as an unknown name, as the scripted provider holds no accounts.
        self::assertSame(
            [
                ResultCode::UNAVAILABLE,
                ResultCode::SUCCESS,
                ResultCode::INVALID_CREDENTIALS,
            ],
            [
                $refused,
                $manager,
                $this->resultCodeOf(fn(LdapClient $client) => $client->bind(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                )),
            ],
        );
    }

    public function test_a_replicas_credential_policy_refuses_an_account_as_an_unknown_name_until_it_is_lifted(): void
    {
        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::POLICY_ACCOUNT,
        );
        $refused = $this->pollUntil(
            fn(): bool => $this->proxiedReadResultAs(self::POLICY_ACCOUNT) === ResultCode::AUTHORIZATION_DENIED,
        );
        $whileRefused = [
            $this->bindResultOf('cn=nobody,dc=foo,dc=bar'),
            $this->bindResultOf(self::POLICY_ACCOUNT),
            $this->resultCodeOf(fn(LdapClient $client) => $client->bind(
                AuthOptionGroup::MANAGER_DN,
                AuthOptionGroup::MANAGER_PASSWORD,
            )),
            $this->binds(
                $this->providerClient(),
                self::POLICY_ACCOUNT,
                '12345',
            ),
        ];

        // More wrong passwords than the lockout allows, which a refused account must never be charged for.
        foreach ([1, 2, 3] as $attempt) {
            $this->binds(
                $this->buildClient('tcp'),
                self::POLICY_ACCOUNT,
                'wrong-' . $attempt,
            );
        }

        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            null,
        );
        $lifted = $this->pollUntil(
            fn(): bool => $this->bindResultOf(self::POLICY_ACCOUNT) === ResultCode::SUCCESS,
        );

        self::assertSame(
            [
                true,
                [
                    ResultCode::INVALID_CREDENTIALS,
                    ResultCode::INVALID_CREDENTIALS,
                    ResultCode::SUCCESS,
                    true,
                ],
                true,
                ResultCode::SUCCESS,
            ],
            [
                $refused,
                $whileRefused,
                $lifted,
                $this->proxiedReadResultAs(self::POLICY_ACCOUNT),
            ],
        );
    }

    public function test_a_replicas_credential_policy_refuses_an_account_over_sasl(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--sasl',
            ],
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        $allowed = [
            $this->saslBindResultOf(MechanismName::PLAIN),
            $this->saslBindResultOf(MechanismName::SCRAM_SHA256),
        ];

        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::POLICY_ACCOUNT,
        );
        $refused = $this->pollUntil(
            fn(): bool => $this->saslBindResultOf(MechanismName::PLAIN) === ResultCode::INVALID_CREDENTIALS,
        );

        self::assertSame(
            [
                [ResultCode::SUCCESS, ResultCode::SUCCESS],
                true,
                ResultCode::INVALID_CREDENTIALS,
            ],
            [
                $allowed,
                $refused,
                $this->saslBindResultOf(MechanismName::SCRAM_SHA256),
            ],
        );
    }

    public function test_a_replicas_credential_policy_refuses_a_deny_groups_member_and_an_account_no_allow_names(): void
    {
        // A server of its own, as the policy it leaves in place would refuse the account in the tests after it.
        $this->createServerProcess(
            'tcp',
            static::runnerArgs(),
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        $group = 'cn=edge-deny,dc=foo,dc=bar';
        $this->writeToProvider(static function (LdapClient $provider) use ($group): void {
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfNames',
                    'cn' => 'edge-deny',
                    'member' => self::POLICY_ACCOUNT,
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($group));

        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_GROUP,
            $group,
        );
        $deniedByGroup = $this->pollUntil(
            fn(): bool => $this->bindResultOf(self::POLICY_ACCOUNT) === ResultCode::INVALID_CREDENTIALS,
        );
        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_GROUP,
            null,
        );
        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_ALLOW_SUBTREE,
            'ou=people,dc=foo,dc=bar',
        );
        $leftOutOfAllow = $this->pollUntil(
            fn(): bool => $this->bindResultOf(self::POLICY_ACCOUNT) === ResultCode::INVALID_CREDENTIALS,
        );

        self::assertSame(
            [true, true],
            [
                $deniedByGroup,
                $leftOutOfAllow,
            ],
        );
    }

    public function test_a_replicas_deny_group_whose_members_it_does_not_hold_refuses_no_one(): void
    {
        $this->createServerProcess(
            'tcp',
            static::runnerArgs(),
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        $group = 'cn=far-deny,dc=foo,dc=bar';
        $member = 'cn=far,' . LdapReplicaCommand::HIDDEN_FROM_SYNC;
        $this->writeToProvider(static function (LdapClient $provider) use ($group, $member): void {
            $provider->create(Entry::fromArray(
                LdapReplicaCommand::HIDDEN_FROM_SYNC,
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'hidden',
                ],
            ));
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'far',
                    'sn' => 'Far',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfNames',
                    'cn' => 'far-deny',
                    'member' => $member,
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($group));

        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::POLICY_ACCOUNT,
        );
        $refused = $this->pollUntil(
            fn(): bool => $this->bindResultOf(self::POLICY_ACCOUNT) === ResultCode::INVALID_CREDENTIALS,
        );
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            SyncOptionGroup::REPLICA_DN,
            Change::reset(NodeEntry::ATTRIBUTE_DENY_SUBTREE),
            Change::replace(
                NodeEntry::ATTRIBUTE_DENY_GROUP,
                $group,
            ),
        )));
        $admitted = $this->pollUntil(
            fn(): bool => $this->bindResultOf(self::POLICY_ACCOUNT) === ResultCode::SUCCESS,
        );

        self::assertSame(
            [true, true],
            [
                $refused,
                $admitted,
            ],
        );
    }

    public function test_a_replicas_credential_policy_refuses_an_account_over_sasl_external(): void
    {
        $isSwoole = in_array(
            '--runner=swoole',
            static::runnerArgs(),
            true,
        );

        if ($isSwoole) {
            self::markTestSkipped('The Swoole runner refuses SASL EXTERNAL.');
        }

        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--external-identity=' . self::POLICY_ACCOUNT,
            ],
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        $allowed = $this->externalBindResult();

        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::POLICY_ACCOUNT,
        );
        $refused = $this->pollUntil(
            fn(): bool => $this->externalBindResult() === ResultCode::INVALID_CREDENTIALS,
        );

        self::assertSame(
            [ResultCode::SUCCESS, true],
            [
                $allowed,
                $refused,
            ],
        );
    }

    public function test_a_replica_holds_no_hash_of_a_provider_administrator(): void
    {
        self::assertSame(
            [false, true],
            [
                $this->replicaHoldsPasswordOf(self::PROVIDER_ADMINISTRATOR),
                $this->replicaHoldsPasswordOf(self::POLICY_ACCOUNT),
            ],
        );
    }

    public function test_a_replica_holds_no_hash_of_an_account_while_the_provider_names_it_an_administrator(): void
    {
        $this->changeProviderAdministrators(Change::add(
            AccessSection::ADMINISTRATOR,
            self::POLICY_ACCOUNT,
        ));
        $withheld = $this->pollUntil(fn(): bool => !$this->replicaHoldsPasswordOf(self::POLICY_ACCOUNT));
        $refused = $this->bindResultOf(self::POLICY_ACCOUNT);
        $admitted = $this->bindResultOf(self::ADMITTED_ACCOUNT);

        $this->changeProviderAdministrators(Change::delete(
            AccessSection::ADMINISTRATOR,
            self::POLICY_ACCOUNT,
        ));
        $restored = $this->pollUntil(
            fn(): bool => $this->bindResultOf(self::POLICY_ACCOUNT) === ResultCode::SUCCESS,
        );

        self::assertSame(
            [
                true,
                ResultCode::INVALID_CREDENTIALS,
                ResultCode::SUCCESS,
                true,
            ],
            [
                $withheld,
                $refused,
                $admitted,
                $restored,
            ],
        );
    }

    public function test_a_replica_holds_no_hash_of_an_account_its_credential_policy_refuses_until_it_is_lifted(): void
    {
        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            self::POLICY_ACCOUNT,
        );
        $withheld = $this->pollUntil(fn(): bool => !$this->replicaHoldsPasswordOf(self::POLICY_ACCOUNT));
        $admittedHeld = $this->replicaHoldsPasswordOf(self::ADMITTED_ACCOUNT);

        $this->setReplicaCredentialPolicy(
            NodeEntry::ATTRIBUTE_DENY_SUBTREE,
            null,
        );
        $restored = $this->pollUntil(fn(): bool => $this->replicaHoldsPasswordOf(self::POLICY_ACCOUNT));

        self::assertSame(
            [true, true, true],
            [
                $withheld,
                $admittedHeld,
                $restored,
            ],
        );
    }

    public function test_a_rule_stored_on_the_provider_hides_entries_the_replica_still_holds(): void
    {
        self::assertNotNull($this->waitForReplica(self::ADMITTED_ACCOUNT));
        $user = $this->openConnectionToReplica();
        $isVisible = self::sees(
            $user,
            self::ADMITTED_ACCOUNT,
        );
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->create(AccessRuleFixture::deny(
            'hide people',
            [
                AccessRuleEntry::EVERY_ENTRY => [],
                AccessRuleEntry::SUBTREE => ['ou=people,dc=foo,dc=bar'],
            ],
        )));
        $isHidden = $this->pollUntil(static fn(): bool => !self::sees(
            $user,
            self::ADMITTED_ACCOUNT,
        ));
        $isHeld = $this->replicaHolds(self::ADMITTED_ACCOUNT);

        $this->asProviderManager(
            static fn(LdapClient $manager) => $manager->delete(AccessRuleFixture::dn('hide people')),
        );

        self::assertSame(
            [true, true, true, true],
            [
                $isVisible,
                $isHidden,
                $isHeld,
                $this->pollUntil(static fn(): bool => self::sees(
                    $user,
                    self::ADMITTED_ACCOUNT,
                )),
            ],
        );
    }

    public function test_a_search_limit_rule_stored_on_the_provider_caps_a_search_on_the_replica(): void
    {
        self::assertNotNull($this->waitForReplica(self::ADMITTED_ACCOUNT));
        $before = $this->searchResultOnReplica();
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->create(LimitRuleFixture::entry(
            'one entry',
            [
                RuleSubjectAttributes::IDENTITY => [],
                RuleSubjectAttributes::USER => [self::POLICY_ACCOUNT],
                LimitRuleFixture::SIZE => ['1'],
            ],
        )));
        $isCapped = $this->pollUntil(
            fn(): bool => $this->searchResultOnReplica() === ResultCode::SIZE_LIMIT_EXCEEDED,
        );

        $this->asProviderManager(
            static fn(LdapClient $manager) => $manager->delete(LimitRuleFixture::dn('one entry')),
        );

        self::assertSame(
            [ResultCode::SUCCESS, true, true],
            [
                $before,
                $isCapped,
                $this->pollUntil(fn(): bool => $this->searchResultOnReplica() === ResultCode::SUCCESS),
            ],
        );
    }

    public function test_a_deny_the_replica_cannot_read_leaves_an_open_connection_unavailable(): void
    {
        $this->createServerProcess(
            'tcp',
            static::runnerArgs(),
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        $user = $this->openConnectionToReplica();
        $before = self::readResult($user);

        $this->storeOnReplica(AccessRuleFixture::deny(
            'from a later version',
            [AccessRuleEntry::RIGHT => ['teleport']],
        ));
        $this->signalReload();

        self::assertSame(
            [ResultCode::SUCCESS, true],
            [
                $before,
                $this->pollUntil(static fn(): bool => self::readResult($user) === ResultCode::UNAVAILABLE),
            ],
        );
    }

    public function test_a_replica_leaves_out_an_allow_it_cannot_read_and_keeps_serving(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--log',
            ],
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        $user = $this->openConnectionToReplica();

        $this->storeOnReplica(AccessRuleFixture::allow(
            'from a later version',
            [AccessRuleEntry::RIGHT => ['teleport']],
        ));
        $this->signalReload();
        $skipped = sprintf(
            "reason='%s'",
            SharedConfigNotAdoptedReason::Skipped->value,
        );

        self::assertSame(
            [
                true,
                ResultCode::SUCCESS,
                true,
            ],
            [
                str_contains(
                    $this->waitForServerOutput($skipped),
                    $skipped,
                ),
                self::readResult($user),
                $this->replicaServes(),
            ],
        );
    }

    public function test_a_replica_is_not_sent_entries_a_stored_rule_denies_the_replicas(): void
    {
        $this->createServerProcess(
            'tcp',
            static::runnerArgs(),
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        $denied = 'ou=denied,dc=foo,dc=bar';
        $this->writeToProvider(static function (LdapClient $provider) use ($denied): void {
            $provider->create(Entry::fromArray(
                $denied,
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'denied',
                ],
            ));
        });
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->create(AccessRuleFixture::deny(
            'keep from replicas',
            [
                RuleSubjectAttributes::IDENTITY => ['replicas'],
                AccessRuleEntry::EVERY_ENTRY => [],
                AccessRuleEntry::SUBTREE => [$denied],
            ],
        )));
        $attempt = 0;

        // An open sync may not follow the rule yet when the first entries are added.
        $isKeptBack = $this->pollUntil(function () use ($denied, &$attempt): bool {
            $attempt++;
            $inside = "cn=inside-$attempt,$denied";
            $outside = "cn=outside-$attempt,dc=foo,dc=bar";
            $this->createPersonsOnProvider(
                $inside,
                $outside,
            );
            self::assertNotNull($this->waitForReplica($outside));

            return !$this->replicaHolds($inside);
        });

        self::assertTrue($isKeptBack);
    }

    private function createPersonsOnProvider(string ...$personDNs): void
    {
        $this->writeToProvider(static function (LdapClient $provider) use ($personDNs): void {
            foreach ($personDNs as $dn) {
                $name = (new Dn($dn))->getRdn()->getValue();
                $provider->create(Entry::fromArray(
                    $dn,
                    [
                        'objectClass' => 'inetOrgPerson',
                        'cn' => $name,
                        'sn' => $name,
                    ],
                ));
            }
        });
    }

    private function openConnectionToReplica(): LdapClient
    {
        $client = $this->buildClient('tcp');
        $client->bind(
            self::POLICY_ACCOUNT,
            '12345',
        );

        return $client;
    }

    /**
     * The result of a search for more than one entry on a new connection to the replica.
     */
    private function searchResultOnReplica(): int
    {
        return $this->resultCodeOf(static function (LdapClient $client): void {
            $client->bind(
                self::POLICY_ACCOUNT,
                '12345',
            );
            $client->search(Operations::search(Filters::present('objectClass'))->base('dc=foo,dc=bar'));
        });
    }

    /**
     * Stores the entry in the replica's own database, past everything that would refuse it.
     */
    private function storeOnReplica(Entry $entry): void
    {
        Container::forServer(TestServerOptions::replicaOn(
            PdoConfig::forSqlite(TestWorker::path('replica.sqlite')),
        ))
            ->get(WriteEntryInterface::class)
            ->store(EntryFixture::withUuid($entry));
    }

    private static function readResult(LdapClient $client): int
    {
        try {
            $client->read(self::POLICY_ACCOUNT);
        } catch (OperationException $e) {
            return $e->getCode();
        }

        return ResultCode::SUCCESS;
    }

    private static function sees(
        LdapClient $client,
        string $dn,
    ): bool {
        try {
            return $client->read($dn) !== null;
        } catch (OperationException $e) {
            if ($e->getCode() !== ResultCode::INSUFFICIENT_ACCESS_RIGHTS) {
                throw $e;
            }

            return false;
        }
    }

    private function replicaHolds(string $dn): bool
    {
        return $this->asManager(static fn(LdapClient $manager): bool => $manager->read($dn) !== null);
    }

    /**
     * Whether the replica's own copy of the entry holds a password, read past every access rule.
     */
    private function replicaHoldsPasswordOf(string $dn): bool
    {
        return $this->asManager(static fn(LdapClient $manager): bool => $manager->read(
            $dn,
            ['userPassword'],
        )?->has('userPassword') === true);
    }

    /**
     * Sets a policy attribute on the replica's node entry to the DN, or removes it when given none.
     */
    private function setReplicaCredentialPolicy(
        string $attribute,
        ?string $dn,
    ): void {
        $change = $dn === null
            ? Change::reset($attribute)
            : Change::replace(
                $attribute,
                $dn,
            );

        $this->asProviderManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            SyncOptionGroup::REPLICA_DN,
            $change,
        )));
    }

    private function changeProviderAdministrators(Change $change): void
    {
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Access->value,
            $change,
        )));
    }

    private function externalBindResult(): int
    {
        $client = new LdapClient((new ClientOptions())
            ->setServers(['127.0.0.1'])
            ->setPort(TestWorker::port())
            ->setSslValidateCert(false)
            ->setSslCert(self::CLIENT_CERT)
            ->setSslCertKey(self::CLIENT_KEY));

        try {
            $client->startTls();
            $client->bindSasl(
                new ExternalOptions(),
                MechanismName::EXTERNAL,
            );

            return ResultCode::SUCCESS;
        } catch (BindException|OperationException $e) {
            return $e->getCode();
        } finally {
            $client->close();
        }
    }

    private function bindResultOf(string $dn): int
    {
        return $this->resultCodeOf(fn(LdapClient $client) => $client->bind(
            $dn,
            '12345',
        ));
    }

    private function saslBindResultOf(MechanismName $mechanism): int
    {
        $options = $mechanism === MechanismName::PLAIN
            ? new PlainOptions()
            : new ScramOptions();

        return $this->resultCodeOf(fn(LdapClient $client) => $client->bindSasl(
            $options
                ->setUsername(self::POLICY_ACCOUNT_UID)
                ->setPassword('12345'),
            $mechanism,
        ));
    }

    private function proxiedReadResultAs(string $dn): int
    {
        return $this->resultCodeOf(static function (LdapClient $client) use ($dn): void {
            $client->bind(
                AuthOptionGroup::MANAGER_DN,
                AuthOptionGroup::MANAGER_PASSWORD,
            );
            $client->read(
                'dc=foo,dc=bar',
                [],
                Controls::proxyAuthorization(AuthzId::fromString('dn:' . $dn)),
            );
        });
    }
}
