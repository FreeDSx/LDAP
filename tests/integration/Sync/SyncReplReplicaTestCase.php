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

namespace Tests\Integration\FreeDSx\Ldap\Sync;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ReferralException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Authorization\AuthzId;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeEntry;
use FreeDSx\Ldap\Server\Logging\NodeRefusedReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ExternalOptions;
use FreeDSx\Sasl\Options\PlainOptions;
use FreeDSx\Sasl\Options\ScramOptions;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ProviderPasswordPolicyTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaMonitorTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaServingTrait;
use Tests\Support\FreeDSx\Ldap\LdapReplicaCommand;
use Tests\Support\FreeDSx\Ldap\Protocol\TestReferralChaser;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\DataSyncRefusedScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\DeletePhaseOnlyScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\OutsideSharedConfigurationScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\PresentThenDeletePhasesScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\ResumedRefreshScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\SharedConfigurationRefusedScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\SharedConfigurationResumeScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\SilentAfterRefreshScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\UnadoptableSharedConfigurationScenario;
use Tests\Support\FreeDSx\Ldap\TestWorker;
use Throwable;

/**
 * A read-only replica mirroring a locally spawned provider over RFC 4533.
 */
abstract class SyncReplReplicaTestCase extends ServerTestCase
{
    use ProviderPasswordPolicyTrait;
    use ReplicaMonitorTrait;
    use ReplicaServingTrait;

    private const EDGE_PASSWORD = 'an-edge-secret-long-enough-for-a-node';

    private const CARRIED_ENTRY_CHANGES = __DIR__ . '/../../resources/changes/replica-carried-entry.ldif';

    private const SHIFTED_UNITS_CHANGES = __DIR__ . '/../../resources/changes/replica-shifted-units.ldif';

    private const RECREATED_MEMBER_CHANGES = __DIR__ . '/../../resources/changes/replica-recreated-member.ldif';

    private const RECREATED_UNIQUE_MEMBER_CHANGES = __DIR__ . '/../../resources/changes/replica-recreated-unique-member.ldif';

    private const REFRESH_MARKER_CHANGES = __DIR__ . '/../../resources/changes/replica-refresh-marker.ldif';

    private const POLICY_ACCOUNT = 'cn=user,dc=foo,dc=bar';

    private const CLIENT_CERT = __DIR__ . '/../../resources/cert/test-cases/ext-client.crt';

    private const CLIENT_KEY = __DIR__ . '/../../resources/cert/test-cases/ext-client.key';

    private const SHARED_SECTIONS = [
        ConfigDn::Limits,
        ConfigDn::Auth,
        ConfigDn::Password,
        ConfigDn::Replication,
        ConfigDn::Nodes,
    ];

    private const RESTORED_PROVIDER_CHANGES = __DIR__ . '/../../resources/changes/replica-restored-provider.ldif';

    /**
     * The provider's database file, with the files SQLite keeps beside it in WAL mode.
     */
    private const PROVIDER_DATABASE_FILES = [
        'server.sqlite',
        'server.sqlite-wal',
        'server.sqlite-shm',
    ];

    public function setUp(): void
    {
        $this->setServerMode('ldap-replica');

        parent::setUp();
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
    }

    public function test_seeded_entries_replicate_to_the_replica(): void
    {
        self::assertNotNull($this->waitForReplica('cn=alice,ou=people,dc=foo,dc=bar'));
    }

    public function test_the_monitor_reports_a_replica_in_step_with_its_provider(): void
    {
        $monitor = $this->waitForReplicaMonitor(
            static fn(Entry $monitor): bool => $monitor->get('replicaState')?->firstValue() === 'persisting'
                && $monitor->get('sharedSyncState')?->firstValue() === 'persisting',
        );

        self::assertSame(
            [
                '0',
                '0',
                true,
                true,
            ],
            [
                $monitor->get('replicaConsecutiveFailures')?->firstValue(),
                $monitor->get('sharedSyncConsecutiveFailures')?->firstValue(),
                $monitor->has('replicaLastSuccessTime'),
                $monitor->has('sharedSyncLastSuccessTime'),
            ],
        );
    }

    public function test_the_providers_shared_configuration_reaches_the_replica(): void
    {
        $provided = $this->asProviderManager(
            static fn(LdapClient $manager): array => array_map(
                static fn(ConfigDn $dn): ?string => $manager->read(
                    $dn->value,
                    ['entryUUID'],
                )?->get('entryUUID')?->firstValue(),
                self::SHARED_SECTIONS,
            ),
        );

        self::assertSame(
            $provided,
            array_map(
                fn(ConfigDn $dn): ?string => $this->waitForReplicaConfig($dn->value)
                    ?->get('entryUUID')?->firstValue(),
                self::SHARED_SECTIONS,
            ),
        );
    }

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

    public function test_the_replica_stores_where_its_sync_of_the_shared_configuration_stands(): void
    {
        self::assertNotNull($this->waitForReplicaConfig(
            ConfigDn::Sync->value,
            attributes: ['freeDSxSyncCookie'],
        )?->get('freeDSxSyncCookie')?->firstValue());
    }

    public function test_a_halted_sync_of_the_shared_configuration_leaves_the_data_sync_running(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . OutsideSharedConfigurationScenario::class,
                '--log',
            ],
        );
        $halted = ServerEvent::ReplicaSyncHalted->messageTemplate();

        if (!str_contains($output, $halted)) {
            $output .= $this->waitForServerOutput($halted);
        }
        $persisted = $this->waitForReplica(ResumedRefreshScenario::PERSISTED_DN);
        $stray = $this->tryReadFromReplica(OutsideSharedConfigurationScenario::STRAY_DN);

        $this->sendServerSignal(SIGTERM);
        $output .= $this->waitForServerExit(10.0);

        self::assertSame(
            [
                true,
                true,
                1,
            ],
            [
                $persisted !== null,
                $stray === null,
                substr_count(
                    $output,
                    $halted,
                ),
            ],
        );
    }

    public function test_a_sync_of_the_shared_configuration_refused_to_a_non_node_halts_without_retrying(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . SharedConfigurationRefusedScenario::class,
                '--monitor',
                '--log',
            ],
        );
        $halted = ServerEvent::ReplicaSyncHalted->messageTemplate();

        if (!str_contains($output, $halted)) {
            $output .= $this->waitForServerOutput($halted);
        }
        $monitor = $this->waitForReplicaMonitor(self::replicaStateIs('persisting'));

        $this->sendServerSignal(SIGTERM);
        $output .= $this->waitForServerExit(10.0);

        self::assertSame(
            [
                'persisting',
                1,
                0,
            ],
            [
                $monitor->get('replicaState')?->firstValue(),
                substr_count(
                    $output,
                    $halted,
                ),
                substr_count(
                    $output,
                    ServerEvent::ReplicaSyncFailed->messageTemplate(),
                ),
            ],
        );
    }

    public function test_a_restarted_replica_resumes_its_sync_of_the_shared_configuration_from_its_stored_cookie(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . SharedConfigurationResumeScenario::class,
            ],
        );
        $this->waitForReplicaServing();
        $stored = $this->waitForReplicaConfig(
            ConfigDn::Sync->value,
            attributes: ['freeDSxSyncCookie'],
        )?->get('freeDSxSyncCookie')?->firstValue();

        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . SharedConfigurationResumeScenario::class,
                '--keep-db',
            ],
        );

        self::assertSame(
            [
                SharedConfigurationResumeScenario::REFRESHED_COOKIE,
                SharedConfigurationResumeScenario::RESUMED,
            ],
            [
                $stored,
                $this->waitForReplicaConfigValue(
                    ConfigDn::Limits->value,
                    'description',
                    SharedConfigurationResumeScenario::RESUMED,
                ),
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
            fn(): bool => $this->bindResultOf(self::POLICY_ACCOUNT) === ResultCode::INVALID_CREDENTIALS,
        );
        $whileRefused = [
            $this->bindResultOf('cn=nobody,dc=foo,dc=bar'),
            $this->proxiedReadResultAs(self::POLICY_ACCOUNT),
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
                    ResultCode::AUTHORIZATION_DENIED,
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

    public function test_a_replica_serves_only_a_shared_configuration_it_adopted_live_or_stored(): void
    {
        $refused = $this->anonymousBindResult();
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Auth->value,
            Change::replace(
                'freeDSxAuthAllowAnonymous',
                'TRUE',
            ),
        )));
        $adoptedLive = $this->pollUntil(fn(): bool => $this->anonymousBindResult() === ResultCode::SUCCESS);

        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--keep-db',
                '--provider-down',
            ],
        );
        $servedStored = $this->anonymousBindResult();

        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--provider-down',
            ],
        );

        self::assertSame(
            [
                ResultCode::INAPPROPRIATE_AUTHENTICATION,
                true,
                ResultCode::SUCCESS,
                ResultCode::UNAVAILABLE,
                ResultCode::UNAVAILABLE,
                true,
                ResultCode::SUCCESS,
            ],
            [
                $refused,
                $adoptedLive,
                $servedStored,
                $this->resultCodeOf(fn(LdapClient $client) => $client->bind(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                )),
                $this->anonymousBindResult(),
                $this->buildClient('tcp')->read() !== null,
                $this->resultCodeOf(fn(LdapClient $client) => $client->bind(
                    AuthOptionGroup::MANAGER_DN,
                    AuthOptionGroup::MANAGER_PASSWORD,
                )),
            ],
        );
    }

    public function test_a_serving_replica_sent_a_section_it_cannot_adopt_becomes_unavailable_and_logs_why(): void
    {
        $this->storeSharedConfiguration();
        $output = $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . UnadoptableSharedConfigurationScenario::class,
                '--keep-db',
                '--log',
            ],
        );
        $notAdopted = ServerEvent::SharedConfigNotAdopted->messageTemplate();

        if (!str_contains($output, $notAdopted)) {
            $output .= $this->waitForServerOutput($notAdopted);
        }

        self::assertSame(
            [
                true,
                true,
            ],
            [
                str_contains(
                    $output,
                    $notAdopted,
                ),
                $this->pollUntil(fn(): bool => !$this->replicaServes()),
            ],
        );
    }

    public function test_the_replicas_manager_is_referred_for_the_shared_configuration(): void
    {
        $this->expectException(ReferralException::class);

        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Limits->value,
            Change::replace(
                'freeDSxLimitSize',
                '4321',
            ),
        )));
    }

    public function test_the_replicas_manager_changes_its_own_password_rather_than_being_referred(): void
    {
        $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::passwordModify(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
            'a-replica-manager-secret',
        )));

        $client = $this->buildClient('tcp');
        $client->bind(
            AuthOptionGroup::MANAGER_DN,
            'a-replica-manager-secret',
        );

        try {
            $server = $client->read(ConfigDn::Root->value);
        } finally {
            $client->sendAndReceive(Operations::modify(
                AuthOptionGroup::MANAGER_DN,
                Change::replace(
                    'userPassword',
                    AuthOptionGroup::MANAGER_PASSWORD,
                ),
            ));
            $client->unbind();
        }

        self::assertNotNull($server);
    }

    /**
     * Full refresh must ship both populations, or it would disagree with the incremental path.
     */
    public function test_seeded_subentries_replicate_to_the_replica(): void
    {
        self::assertNotNull($this->waitForReplica('cn=sync-policy,ou=people,dc=foo,dc=bar'));
    }

    public function test_an_add_on_the_provider_propagates_to_the_replica(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'cn=dave,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'dave',
                    'sn' => 'Davis',
                ],
            ));
        });

        self::assertNotNull($this->waitForReplica('cn=dave,ou=people,dc=foo,dc=bar'));
    }

    public function test_a_delete_on_the_provider_propagates_to_the_replica(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'cn=eve,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'eve',
                    'sn' => 'Evans',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('cn=eve,ou=people,dc=foo,dc=bar'));

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->delete('cn=eve,ou=people,dc=foo,dc=bar');
        });
        self::assertNull($this->waitForReplicaGone('cn=eve,ou=people,dc=foo,dc=bar'));
    }

    /**
     * Coalesced deletes name only UUIDs, so the replica has to resolve each one rather than read a DN off the message.
     */
    public function test_multiple_deletes_on_the_provider_propagate_as_a_uuid_set(): void
    {
        $dns = [
            'cn=ivan,ou=people,dc=foo,dc=bar',
            'cn=judy,ou=people,dc=foo,dc=bar',
            'cn=karl,ou=people,dc=foo,dc=bar',
        ];

        $this->writeToProvider(static function (LdapClient $provider) use ($dns): void {
            foreach ($dns as $dn) {
                $provider->create(Entry::fromArray(
                    $dn,
                    [
                        'objectClass' => 'inetOrgPerson',
                        'cn' => explode('=', explode(',', $dn)[0])[1],
                        'sn' => 'Doomed',
                    ],
                ));
            }
        });

        foreach ($dns as $dn) {
            self::assertNotNull($this->waitForReplica($dn));
        }

        $this->writeToProvider(static function (LdapClient $provider) use ($dns): void {
            foreach ($dns as $dn) {
                $provider->delete($dn);
            }
        });

        foreach ($dns as $dn) {
            self::assertNull(
                $this->waitForReplicaGone($dn),
                'Every entry named by the delete set must be removed from the replica.',
            );
        }
    }

    /**
     * RFC 4533 §3.6 keys entries by entryUUID, so a move must relocate the replica's copy rather than add a second.
     */
    public function test_a_rename_on_the_provider_relocates_rather_than_duplicating(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'cn=frank,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'frank',
                    'sn' => 'Franklin',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('cn=frank,ou=people,dc=foo,dc=bar'));

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->rename(
                'cn=frank,ou=people,dc=foo,dc=bar',
                'cn=franklin',
            );
        });

        self::assertNotNull($this->waitForReplica('cn=franklin,ou=people,dc=foo,dc=bar'));
        self::assertNull(
            $this->waitForReplicaGone('cn=frank,ou=people,dc=foo,dc=bar'),
            'The replica must not keep the entry at the DN it moved from.',
        );
    }

    /**
     * A subtree move journals one record per relocated entry, so every descendant has to relocate too.
     */
    public function test_a_subtree_move_on_the_provider_relocates_every_descendant(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'ou=staff,dc=foo,dc=bar',
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'staff',
                ],
            ));
            $provider->create(Entry::fromArray(
                'cn=grace,ou=staff,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'grace',
                    'sn' => 'Hopper',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('cn=grace,ou=staff,dc=foo,dc=bar'));

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->rename(
                'ou=staff,dc=foo,dc=bar',
                'ou=crew',
            );
        });

        self::assertNotNull($this->waitForReplica('cn=grace,ou=crew,dc=foo,dc=bar'));
        self::assertNull(
            $this->waitForReplicaGone('cn=grace,ou=staff,dc=foo,dc=bar'),
            'A descendant must not be left behind beneath the old base.',
        );
        self::assertNull(
            $this->waitForReplicaGone('ou=staff,dc=foo,dc=bar'),
            'The moved base must not be left behind either.',
        );
    }

    public function test_an_entry_moved_where_the_sync_identity_cannot_read_leaves_the_replica(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                LdapReplicaCommand::HIDDEN_FROM_SYNC,
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'hidden',
                ],
            ));
            $provider->create(Entry::fromArray(
                'cn=ivy,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'ivy',
                    'sn' => 'Ivy',
                    'userPassword' => 'ivypass',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('cn=ivy,ou=people,dc=foo,dc=bar'));
        $this->assertBind(
            'cn=ivy,ou=people,dc=foo,dc=bar',
            'ivypass',
            true,
        );

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->move(
                'cn=ivy,ou=people,dc=foo,dc=bar',
                LdapReplicaCommand::HIDDEN_FROM_SYNC,
            );
        });

        self::assertNull($this->waitForReplicaGone('cn=ivy,ou=people,dc=foo,dc=bar'));
        $this->assertBind(
            'cn=ivy,ou=people,dc=foo,dc=bar',
            'ivypass',
            false,
        );
    }

    public function test_a_client_write_to_the_replica_is_referred_to_the_provider(): void
    {
        self::assertNotNull($this->waitForReplica('cn=alice,ou=people,dc=foo,dc=bar'));

        $client = $this->buildClient('tcp');
        $client->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        try {
            $this->expectException(ReferralException::class);
            $client->create(Entry::fromArray(
                'cn=nope,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'nope',
                    'sn' => 'Nope',
                ],
            ));
        } finally {
            $client->unbind();
        }
    }

    /**
     * The URL is generated on one side and parsed on the other, so only a round trip proves either.
     */
    public function test_the_referral_url_survives_the_round_trip_to_the_client(): void
    {
        self::assertNotNull($this->waitForReplica('cn=alice,ou=people,dc=foo,dc=bar'));

        $client = $this->buildClient('tcp');
        $client->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        try {
            $client->create(Entry::fromArray(
                'cn=nope,ou=people,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'nope',
                    'sn' => 'Nope',
                ],
            ));

            self::fail('The write should have been referred to the provider.');
        } catch (ReferralException $e) {
            $referrals = $e->getReferrals();

            self::assertCount(
                1,
                $referrals,
            );
            self::assertSame(
                sprintf(
                    'ldap://127.0.0.1:%d/',
                    TestWorker::port(TestWorker::OFFSET_PROVIDER),
                ),
                $referrals[0]->toString(),
            );
            self::assertSame(
                '127.0.0.1',
                $referrals[0]->getHost(),
            );
            self::assertSame(
                TestWorker::port(TestWorker::OFFSET_PROVIDER),
                $referrals[0]->getPort(),
            );
            self::assertFalse($referrals[0]->getUseSsl());
        } finally {
            $client->unbind();
        }
    }

    public function test_a_client_following_the_referral_writes_to_the_provider(): void
    {
        self::assertNotNull($this->waitForReplica('cn=alice,ou=people,dc=foo,dc=bar'));

        $client = $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port())
                ->setServers(['127.0.0.1'])
                ->setSslValidateCert(false)
                ->setReferral(LdapClient::REFERRAL_FOLLOW)
                ->setReferralChaser(new TestReferralChaser(
                    'cn=admin,dc=foo,dc=bar',
                    '12345',
                )),
        );
        $client->bind(
            'cn=admin,dc=foo,dc=bar',
            '12345',
        );
        $client->create(Entry::fromArray(
            'cn=followed,ou=people,dc=foo,dc=bar',
            [
                'objectClass' => 'inetOrgPerson',
                'cn' => 'followed',
                'sn' => 'Followed',
            ],
        ));

        self::assertNotNull($this->waitForReplica('cn=followed,ou=people,dc=foo,dc=bar'));
    }

    public function test_a_password_modify_on_the_replica_is_referred_to_the_provider(): void
    {
        $target = 'cn=user,dc=foo,dc=bar';
        self::assertNotNull($this->waitForReplica($target));

        $client = $this->buildClient('tcp');
        $client->bind(
            $target,
            '12345',
        );

        try {
            $this->expectException(ReferralException::class);
            $client->sendAndReceive(Operations::passwordModify(
                $target,
                '12345',
                'localonly',
            ));
        } finally {
            $client->unbind();
        }
    }

    public function test_an_entry_deleted_and_readded_at_one_dn_in_one_window_replicates_as_the_new_entry(): void
    {
        $dn = 'cn=reused,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'reused',
                    'sn' => 'Original',
                    'userPassword' => 'oldpass',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($dn));

        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->delete($dn);
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'reused',
                    'sn' => 'Recreated',
                    'userPassword' => 'newpass',
                ],
            ));
        });
        $uuid = $this->providerUuidOf($dn);

        self::assertSame(
            $uuid,
            $this->waitForReplicaUuid(
                $dn,
                $uuid,
            ),
        );
        $this->assertBind(
            $dn,
            'newpass',
            true,
        );
    }

    public function test_an_entry_renamed_onto_a_dn_deleted_in_the_same_window_replicates_at_that_dn(): void
    {
        $target = 'cn=vacated,ou=people,dc=foo,dc=bar';
        $mover = 'cn=arriving,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($target, $mover): void {
            foreach ([$target, $mover] as $dn) {
                $provider->create(Entry::fromArray(
                    $dn,
                    [
                        'objectClass' => 'inetOrgPerson',
                        'cn' => explode('=', explode(',', $dn)[0])[1],
                        'sn' => 'Shuffled',
                    ],
                ));
            }
        });
        self::assertNotNull($this->waitForReplica($target));
        self::assertNotNull($this->waitForReplica($mover));
        $moverUuid = $this->providerUuidOf($mover);

        $this->writeToProvider(static function (LdapClient $provider) use ($target, $mover): void {
            $provider->delete($target);
            $provider->rename(
                $mover,
                'cn=vacated',
            );
        });

        self::assertSame(
            $moverUuid,
            $this->waitForReplicaUuid(
                $target,
                $moverUuid,
            ),
        );
        self::assertNull($this->waitForReplicaGone($mover));
    }

    public function test_repeated_failed_binds_lock_the_account_locally_on_the_replica(): void
    {
        $lockme = 'cn=lockme,ou=people,dc=foo,dc=bar';
        self::assertNotNull($this->waitForReplica($lockme));

        // The correct password works before any failures.
        $this->assertBind(
            $lockme,
            '12345',
            true,
        );

        // Two failed binds, each on a separate connection, reach pwdMaxFailure and lock locally.
        $this->assertBind(
            $lockme,
            'wrong',
            false,
        );
        $this->assertBind(
            $lockme,
            'wrong',
            false,
        );

        // The correct password is now rejected: the replica enforces its local lock across connections.
        $this->assertBind(
            $lockme,
            '12345',
            false,
        );
    }

    public function test_a_bind_on_the_replica_keeps_the_account_from_idling_until_max_idle_passes_since_it(): void
    {
        $dn = 'cn=idler,ou=idle,ou=people,dc=foo,dc=bar';
        $this->createPolicyOnProvider(
            'idle',
            ['pwdMaxIdle' => '6'],
        );
        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'idler',
                    'sn' => 'Idler',
                    'userPassword' => 'idlepass',
                ],
            ));
        });
        $changedBy = microtime(true);
        self::assertNotNull($this->waitForReplica($dn));
        $binds = [];

        foreach ([2, 6, 14] as $secondsAfterTheChange) {
            usleep((int) max(
                0,
                ($changedBy + $secondsAfterTheChange - microtime(true)) * 1_000_000,
            ));
            $binds[] = $this->replicaBinds(
                $dn,
                'idlepass',
            );
        }

        self::assertSame(
            [
                true,
                true,
                false,
            ],
            $binds,
        );
    }

    public function test_an_account_recreated_at_a_dn_starts_without_the_deleted_accounts_failures(): void
    {
        $dn = 'cn=recreated,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'recreated',
                    'sn' => 'Original',
                    'userPassword' => 'oldpass',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($dn));
        $this->assertBind(
            $dn,
            'wrong',
            false,
        );

        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->delete($dn);
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'recreated',
                    'sn' => 'Recreated',
                    'userPassword' => 'newpass',
                ],
            ));
        });
        $uuid = $this->providerUuidOf($dn);
        self::assertSame(
            $uuid,
            $this->waitForReplicaUuid(
                $dn,
                $uuid,
            ),
        );

        // One genuine failure stays below the threshold of two, unless the deleted account's failure carried over.
        $this->assertBind(
            $dn,
            'wrong',
            false,
        );
        $this->assertBind(
            $dn,
            'newpass',
            true,
        );
    }

    public function test_a_locally_locked_account_stays_locked_after_the_provider_renames_it(): void
    {
        $dn = 'cn=renamelock,ou=people,dc=foo,dc=bar';
        $renamed = 'cn=renamedlock,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'renamelock',
                    'sn' => 'Locked',
                    'userPassword' => 'secret',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($dn));
        $this->assertBind(
            $dn,
            'wrong',
            false,
        );
        $this->assertBind(
            $dn,
            'wrong',
            false,
        );

        // The rename waits for the forward, which it would otherwise race.
        self::assertTrue(
            $this->waitForProviderLock($dn),
            'The account should first lock on the provider via forward.',
        );

        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->rename(
                $dn,
                'cn=renamedlock',
            );
        });
        self::assertNotNull($this->waitForReplica($renamed));

        $this->assertBind(
            $renamed,
            'secret',
            false,
        );
    }

    public function test_a_group_keeps_a_member_the_provider_renames(): void
    {
        $member = 'cn=teammate,ou=people,dc=foo,dc=bar';
        $renamed = 'cn=renamedmate,ou=people,dc=foo,dc=bar';
        $group = 'cn=team,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'teammate',
                    'sn' => 'Mate',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfNames',
                    'cn' => 'team',
                    'member' => $member,
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($group));

        $this->writeToProvider(static function (LdapClient $provider) use ($member): void {
            $provider->rename(
                $member,
                'cn=renamedmate',
            );
        });
        self::assertNotNull($this->waitForReplica($renamed));

        self::assertSame(
            [$renamed],
            array_values($this->tryReadFromReplica($group, ['member'])?->get('member')?->getValues() ?? []),
        );
    }

    public function test_a_group_keeps_a_member_renamed_away_while_a_new_entry_takes_its_dn(): void
    {
        $member = 'cn=claimed,ou=people,dc=foo,dc=bar';
        $renamed = 'cn=claimedaway,ou=people,dc=foo,dc=bar';
        $group = 'cn=claimteam,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'claimed',
                    'sn' => 'Original',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfNames',
                    'cn' => 'claimteam',
                    'member' => $member,
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($group));
        $memberUuid = $this->providerUuidOf($member);

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $renamed): void {
            $provider->rename(
                $member,
                'cn=claimedaway',
            );
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'claimed',
                    'sn' => 'Newcomer',
                ],
            ));
            $provider->sendAndReceive(Operations::modify(
                $renamed,
                Change::replace(
                    'sn',
                    'Moved',
                ),
            ));
        });
        $newcomerUuid = $this->providerUuidOf($member);

        self::assertSame(
            $memberUuid,
            $this->waitForReplicaUuid(
                $renamed,
                $memberUuid,
            ),
        );
        self::assertSame(
            $newcomerUuid,
            $this->waitForReplicaUuid(
                $member,
                $newcomerUuid,
            ),
        );
        self::assertSame(
            [$renamed],
            array_values($this->tryReadFromReplica($group, ['member'])?->get('member')?->getValues() ?? []),
        );
    }

    public function test_a_parent_whose_last_child_is_deleted_after_a_full_refresh_has_no_subordinates_on_the_replica(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'ou=solo,dc=foo,dc=bar',
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'solo',
                ],
            ));
            $provider->create(Entry::fromArray(
                'cn=only,ou=solo,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'only',
                    'sn' => 'Only',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('cn=only,ou=solo,dc=foo,dc=bar'));

        $this->restartAfterProviderChanges(self::REFRESH_MARKER_CHANGES);
        self::assertNotNull($this->waitForReplica('cn=refreshed,ou=people,dc=foo,dc=bar'));

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->delete('cn=only,ou=solo,dc=foo,dc=bar');
        });
        self::assertNull($this->waitForReplicaGone('cn=only,ou=solo,dc=foo,dc=bar'));

        self::assertSame(
            'FALSE',
            $this->tryReadFromReplica(
                'ou=solo,dc=foo,dc=bar',
                ['hasSubordinates'],
            )?->get('hasSubordinates')?->firstValue(),
        );
    }

    public function test_a_replica_down_while_its_provider_is_restored_from_a_copy_drops_what_the_restore_lost(): void
    {
        $checkpoint = TestWorker::path('replica.cookie');
        if (file_exists($checkpoint)) {
            unlink($checkpoint);
        }

        try {
            $this->runReplicaWithCheckpoint($checkpoint);
            $this->waitForReplicaMonitor(self::replicaStateIs('persisting'));
            $this->stopServer();
            $this->copyProviderDatabase();

            $this->runReplicaWithCheckpoint(
                $checkpoint,
                [
                    '--keep-db',
                    '--keep-provider-db',
                ],
            );
            $this->writeToProvider(static function (LdapClient $provider): void {
                $provider->create(Entry::fromArray(
                    'cn=lost,ou=people,dc=foo,dc=bar',
                    [
                        'objectClass' => 'inetOrgPerson',
                        'cn' => 'lost',
                        'sn' => 'Lost',
                    ],
                ));
            });
            self::assertNotNull($this->waitForReplica('cn=lost,ou=people,dc=foo,dc=bar'));
            $this->stopServer();
            $this->restoreProviderDatabase();

            $this->runReplicaWithCheckpoint(
                $checkpoint,
                [
                    '--keep-db',
                    '--keep-provider-db',
                    '--provider-changes=' . self::RESTORED_PROVIDER_CHANGES,
                ],
            );

            self::assertNotNull($this->waitForReplica('cn=restored-first,ou=people,dc=foo,dc=bar'));
            self::assertNull($this->waitForReplicaGone('cn=lost,ou=people,dc=foo,dc=bar'));
        } finally {
            if (file_exists($checkpoint)) {
                unlink($checkpoint);
            }
        }
    }

    public function test_a_present_phase_then_a_delete_phase_removes_what_the_present_phase_left_out(): void
    {
        $this->resumeFromScriptedProvider(PresentThenDeletePhasesScenario::class);

        self::assertNull($this->tryReadFromReplica(ResumedRefreshScenario::LEFT_OUT_DN));
        self::assertNull($this->tryReadFromReplica(ResumedRefreshScenario::DELETED_DN));
        self::assertNotNull($this->tryReadFromReplica(ResumedRefreshScenario::KEPT_DN));
        self::assertNotNull($this->tryReadFromReplica(ResumedRefreshScenario::ADDED_DN));
        self::assertNotNull($this->tryReadFromReplica(ResumedRefreshScenario::DELETE_PHASE_ADDED_DN));
    }

    public function test_a_refresh_with_only_a_delete_phase_keeps_what_it_did_not_mention(): void
    {
        $this->resumeFromScriptedProvider(DeletePhaseOnlyScenario::class);

        self::assertNull($this->tryReadFromReplica(ResumedRefreshScenario::DELETED_DN));
        self::assertNotNull($this->tryReadFromReplica(ResumedRefreshScenario::KEPT_DN));
        self::assertNotNull($this->tryReadFromReplica(ResumedRefreshScenario::LEFT_OUT_DN));
        self::assertNotNull($this->tryReadFromReplica(ResumedRefreshScenario::ADDED_DN));
    }

    public function test_a_replica_whose_primary_goes_silent_reconnects_after_the_idle_timeout(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . SilentAfterRefreshScenario::class,
                '--idle-timeout=2',
                '--log',
            ],
        );

        $output = $this->waitForServerOutputCount(
            ServerEvent::ReplicaIdleReconnect->messageTemplate(),
            2,
        );

        self::assertStringNotContainsString(
            ServerEvent::ReplicaSyncFailed->messageTemplate(),
            $output,
        );
    }

    public function test_a_replica_sent_an_entry_outside_its_naming_contexts_halts_its_sync_and_keeps_serving(): void
    {
        // The provider holds dc=other,dc=test; this replica does not declare it.
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--sync-base=',
                '--reconnect-backoff=0.1',
                '--monitor',
                '--log',
            ],
        );
        $this->waitForReplicaMonitor(self::replicaStateIs('stopped'));
        // Long enough for a daemon that retried, or ended, to show it in the log.
        usleep(1_500_000);
        $replicated = $this->asManager(static fn(LdapClient $manager): ?Entry => $manager->read('dc=foo,dc=bar'));

        // The sync halted during its first refresh, which never completed.
        $bind = $this->resultCodeOf(fn(LdapClient $client) => $client->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        ));

        $this->sendServerSignal(SIGTERM);
        $output = $this->waitForServerExit(10.0);

        self::assertSame(
            [
                true,
                ResultCode::UNAVAILABLE,
                true,
                false,
                false,
            ],
            [
                $replicated !== null,
                $bind,
                // The halt itself may be logged before the ready marker, whose output the harness discards.
                substr_count(
                    $output,
                    ServerEvent::ReplicaSyncHalted->messageTemplate(),
                ) <= 1,
                str_contains(
                    $output,
                    ServerEvent::ReplicaSyncFailed->messageTemplate(),
                ),
                str_contains(
                    $output,
                    ServerEvent::TaskFailed->messageTemplate(),
                ),
            ],
        );
    }

    public function test_a_full_refresh_moves_back_an_entry_its_stale_parent_carried_away(): void
    {
        $carried = 'cn=carried,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($carried): void {
            $provider->create(Entry::fromArray(
                $carried,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'carried',
                    'sn' => 'Carried',
                ],
            ));
            $provider->create(Entry::fromArray(
                'ou=carrier,dc=foo,dc=bar',
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'carrier',
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica('ou=carrier,dc=foo,dc=bar'));
        $uuid = $this->providerUuidOf($carried);

        $this->restartAfterProviderChanges(self::CARRIED_ENTRY_CHANGES);

        self::assertSame(
            $uuid,
            $this->waitForReplicaUuid(
                'cn=carried,ou=carrier,dc=foo,dc=bar',
                $uuid,
            ),
        );
        self::assertNull($this->waitForReplicaGone('cn=carried,ou=carrier-old,dc=foo,dc=bar'));
    }

    public function test_a_full_refresh_moves_back_an_entry_that_moving_another_back_carried_away(): void
    {
        $this->writeToProvider(static function (LdapClient $provider): void {
            foreach (['shift-y', 'shift-q0', 'shift-x', 'shift-q'] as $unit) {
                $provider->create(Entry::fromArray(
                    'ou=' . $unit . ',dc=foo,dc=bar',
                    [
                        'objectClass' => 'organizationalUnit',
                        'ou' => $unit,
                    ],
                ));
            }
            $provider->create(Entry::fromArray(
                'cn=shift-leaf,ou=shift-x,dc=foo,dc=bar',
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'shift-leaf',
                    'sn' => 'Leaf',
                ],
            ));
            $provider->move(
                'ou=shift-x,dc=foo,dc=bar',
                'ou=shift-q,dc=foo,dc=bar',
            );
        });
        $leaf = 'cn=shift-leaf,ou=shift-x,ou=shift-q,dc=foo,dc=bar';
        self::assertNotNull($this->waitForReplica($leaf));
        $uuid = $this->providerUuidOf($leaf);

        $this->restartAfterProviderChanges(self::SHIFTED_UNITS_CHANGES);

        self::assertSame(
            $uuid,
            $this->waitForReplicaUuid(
                'cn=shift-leaf,ou=shift-x,ou=shift-r,dc=foo,dc=bar',
                $uuid,
            ),
        );
    }

    public function test_a_full_refresh_links_a_group_to_the_entry_created_again_at_its_members_dn(): void
    {
        $member = 'cn=recreated,ou=people,dc=foo,dc=bar';
        $group = 'cn=reteam,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'recreated',
                    'sn' => 'Original',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfNames',
                    'cn' => 'reteam',
                    'member' => $member,
                ],
            ));
        });
        self::assertSame(
            [$member],
            $this->waitForReplicaValues(
                $group,
                'member',
                [$member],
            ),
        );

        $this->restartAfterProviderChanges(self::RECREATED_MEMBER_CHANGES);
        $uuid = $this->providerUuidOf($member);

        self::assertSame(
            $uuid,
            $this->waitForReplicaUuid(
                $member,
                $uuid,
            ),
        );
        self::assertSame(
            [$member],
            $this->waitForReplicaValues(
                $group,
                'member',
                [$member],
            ),
        );
    }

    public function test_a_group_keeps_a_unique_member_and_its_uid_the_provider_renames(): void
    {
        $member = 'cn=uniquemate,ou=people,dc=foo,dc=bar';
        $renamed = 'cn=renameduniquemate,ou=people,dc=foo,dc=bar';
        $group = 'cn=uniqueteam,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'uniquemate',
                    'sn' => 'Mate',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfUniqueNames',
                    'cn' => 'uniqueteam',
                    'uniqueMember' => $member . "#'0101'B",
                ],
            ));
        });
        self::assertNotNull($this->waitForReplica($group));

        $this->writeToProvider(static function (LdapClient $provider) use ($member): void {
            $provider->rename(
                $member,
                'cn=renameduniquemate',
            );
        });
        self::assertNotNull($this->waitForReplica($renamed));

        self::assertSame(
            [$renamed . "#'0101'B"],
            array_values($this->tryReadFromReplica(
                $group,
                ['uniqueMember'],
            )?->get('uniqueMember')?->getValues() ?? []),
        );
    }

    public function test_a_full_refresh_links_a_unique_member_and_its_uid_to_the_entry_created_again_at_its_dn(): void
    {
        $member = 'cn=recreatedunique,ou=people,dc=foo,dc=bar';
        $group = 'cn=reuniqueteam,ou=people,dc=foo,dc=bar';

        $this->writeToProvider(static function (LdapClient $provider) use ($member, $group): void {
            $provider->create(Entry::fromArray(
                $member,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'recreatedunique',
                    'sn' => 'Original',
                ],
            ));
            $provider->create(Entry::fromArray(
                $group,
                [
                    'objectClass' => 'groupOfUniqueNames',
                    'cn' => 'reuniqueteam',
                    'uniqueMember' => $member . "#'0101'B",
                ],
            ));
        });
        self::assertSame(
            [$member . "#'0101'B"],
            $this->waitForReplicaValues(
                $group,
                'uniqueMember',
                [$member . "#'0101'B"],
            ),
        );

        $this->restartAfterProviderChanges(self::RECREATED_UNIQUE_MEMBER_CHANGES);
        $uuid = $this->providerUuidOf($member);

        self::assertSame(
            $uuid,
            $this->waitForReplicaUuid(
                $member,
                $uuid,
            ),
        );
        self::assertSame(
            [$member . "#'0101'B"],
            $this->waitForReplicaValues(
                $group,
                'uniqueMember',
                [$member . "#'0101'B"],
            ),
        );
    }

    /**
     * Hook for subclasses to name the runner the replica and its provider run under.
     *
     * @return list<string>
     */
    protected static function runnerArgs(): array
    {
        return [];
    }

    /**
     * Restarts both servers on the databases they hold, with the provider replaying changes the replica missed.
     */
    private function restartAfterProviderChanges(string $changes): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--keep-db',
                '--keep-provider-db',
                '--provider-changes=' . $changes,
            ],
        );
    }

    /**
     * The result code the replica answers the work with on a connection of its own, success when it throws nothing.
     *
     * @param callable(LdapClient): mixed $work
     */
    private function resultCodeOf(callable $work): int
    {
        $client = $this->buildClient('tcp');

        try {
            $work($client);

            return ResultCode::SUCCESS;
        } catch (BindException|OperationException $e) {
            return $e->getCode();
        } finally {
            try {
                $client->unbind();
            } catch (Throwable) {
                // The connection may already be gone after a refused request.
            }
        }
    }

    private function anonymousBindResult(): int
    {
        return $this->resultCodeOf(static fn(LdapClient $client) => $client->sendAndReceive(
            Operations::bindAnonymously(),
        ));
    }

    /**
     * Stores an adoptable copy of the shared configuration, which a restart on the kept database serves from at once.
     */
    private function storeSharedConfiguration(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . SilentAfterRefreshScenario::class,
            ],
        );
        $this->waitForReplicaServing();
    }

    /**
     * Polls as the replica's manager until the entry holds the value, returning what it last held.
     */
    private function waitForReplicaConfigValue(
        string $dn,
        string $attribute,
        string $value,
        float $timeoutSeconds = 15.0,
    ): ?string {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $held = $this->waitForReplicaConfig(
                $dn,
                attributes: [$attribute],
            )?->get($attribute)?->firstValue();

            if ($held === $value) {
                return $held;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $held;
    }

    /**
     * @param list<string> $args
     */
    private function runReplicaWithCheckpoint(
        string $checkpoint,
        array $args = [],
    ): void {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--monitor',
                '--checkpoint=' . $checkpoint,
                ...$args,
            ],
        );
    }

    private function copyProviderDatabase(): void
    {
        foreach (self::PROVIDER_DATABASE_FILES as $file) {
            $backup = TestWorker::path('backup-' . $file);
            if (file_exists($backup)) {
                unlink($backup);
            }
            if (file_exists(TestWorker::path($file))) {
                copy(
                    TestWorker::path($file),
                    $backup,
                );
            }
        }
    }

    private function restoreProviderDatabase(): void
    {
        foreach (self::PROVIDER_DATABASE_FILES as $file) {
            $backup = TestWorker::path('backup-' . $file);
            if (file_exists(TestWorker::path($file))) {
                unlink(TestWorker::path($file));
            }
            if (file_exists($backup)) {
                rename(
                    $backup,
                    TestWorker::path($file),
                );
            }
        }
    }

    /**
     * The change persisted after the resumed refresh shows the replica has handled all of it.
     *
     * @param class-string<ResumedRefreshScenario> $scenario
     */
    private function resumeFromScriptedProvider(string $scenario): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . $scenario,
            ],
        );

        self::assertNotNull($this->waitForReplica(ResumedRefreshScenario::PERSISTED_DN));
    }

    private function replicaBinds(
        string $dn,
        string $password,
    ): bool {
        return $this->binds(
            $this->buildClient('tcp'),
            $dn,
            $password,
        );
    }

    private function binds(
        LdapClient $client,
        string $dn,
        string $password,
    ): bool {
        try {
            $client->bind(
                $dn,
                $password,
            );

            return true;
        } catch (BindException) {
            return false;
        } finally {
            try {
                $client->unbind();
            } catch (Throwable) {
                // The connection may already be gone after a failed bind.
            }
        }
    }

    private function assertBind(
        string $dn,
        string $password,
        bool $shouldSucceed,
    ): void {
        self::assertSame(
            $shouldSucceed,
            $this->replicaBinds(
                $dn,
                $password,
            ),
            sprintf(
                'Expected the bind for %s to %s.',
                $dn,
                $shouldSucceed ? 'succeed' : 'fail',
            ),
        );
    }

    /**
     * Reads as the replica's manager, the one identity there that may read configuration.
     *
     * @param list<string> $attributes
     */
    private function waitForReplicaConfig(
        string $dn,
        bool $gone = false,
        array $attributes = ['*', '+'],
        float $timeoutSeconds = 15.0,
    ): ?Entry {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $entry = $this->asManager(static fn(LdapClient $manager): ?Entry => $manager->read(
                $dn,
                $attributes,
            ));

            if (($entry === null) === $gone) {
                return $entry;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $entry;
    }

    private function providerClient(): LdapClient
    {
        return $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port(TestWorker::OFFSET_PROVIDER))
                ->setServers(['127.0.0.1']),
        );
    }

    private function asProviderManager(callable $work): mixed
    {
        $manager = $this->providerClient();
        $manager->bind(
            AuthOptionGroup::MANAGER_DN,
            AuthOptionGroup::MANAGER_PASSWORD,
        );

        try {
            return $work($manager);
        } finally {
            $manager->unbind();
        }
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
                ->setUsername(self::POLICY_ACCOUNT)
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

    private function waitForReplica(
        string $dn,
        float $timeoutSeconds = 15.0,
    ): ?Entry {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $entry = $this->tryReadFromReplica($dn);

            if ($entry !== null) {
                return $entry;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return null;
    }

    private function waitForReplicaGone(
        string $dn,
        float $timeoutSeconds = 15.0,
    ): ?Entry {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $entry = $this->tryReadFromReplica($dn);

            if ($entry === null) {
                return null;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $entry;
    }

    private function waitForReplicaUuid(
        string $dn,
        string $uuid,
        float $timeoutSeconds = 15.0,
    ): ?string {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $held = $this->tryReadFromReplica(
                $dn,
                ['entryUUID'],
            )?->get('entryUUID')?->firstValue();

            if ($held === $uuid) {
                return $held;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $held;
    }

    /**
     * @param list<string> $values
     *
     * @return list<string>
     */
    private function waitForReplicaValues(
        string $dn,
        string $attribute,
        array $values,
        float $timeoutSeconds = 15.0,
    ): array {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $held = array_values($this->tryReadFromReplica(
                $dn,
                [$attribute],
            )?->get($attribute)?->getValues() ?? []);

            if ($held === $values) {
                return $held;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return $held;
    }

    /**
     * @param list<string> $attributes
     */
    private function tryReadFromReplica(
        string $dn,
        array $attributes = [],
    ): ?Entry {
        try {
            $client = $this->buildClient('tcp');
            $client->bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            );
            $entry = $client->read(
                $dn,
                $attributes,
            );
            $client->unbind();

            return $entry;
        } catch (Throwable) {
            return null;
        }
    }

    private function waitForProviderLock(
        string $dn,
        float $timeoutSeconds = 15.0,
    ): bool {
        $deadline = microtime(true) + $timeoutSeconds;

        do {
            $locked = false;
            $this->writeToProvider(static function (LdapClient $provider) use ($dn, &$locked): void {
                $locked = $provider->read(
                    $dn,
                    [PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME],
                )?->get(PasswordPolicyOid::NAME_PWD_ACCOUNT_LOCKED_TIME) !== null;
            });

            if ($locked) {
                return true;
            }

            usleep(100_000);
        } while (microtime(true) < $deadline);

        return false;
    }

    private function providerUuidOf(string $dn): string
    {
        $uuid = null;

        $this->writeToProvider(static function (LdapClient $provider) use ($dn, &$uuid): void {
            $uuid = $provider->read(
                $dn,
                ['entryUUID'],
            )?->get('entryUUID')?->firstValue();
        });

        self::assertIsString($uuid);

        return $uuid;
    }

    /**
     * @param callable(LdapClient): void $write
     */
    private function writeToProvider(callable $write): void
    {
        $provider = $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port(TestWorker::OFFSET_PROVIDER))
                ->setServers(['127.0.0.1'])
                ->setSslValidateCert(false),
        );

        try {
            $provider->bind(
                'cn=admin,dc=foo,dc=bar',
                '12345',
            );
            $write($provider);
        } finally {
            $provider->unbind();
        }
    }
}
