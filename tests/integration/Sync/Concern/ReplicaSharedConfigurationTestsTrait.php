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

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\ReferralException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SaslEntry;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\AddedSchemaScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\InterruptedSharedConfigurationScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\OutsideSharedConfigurationScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\ResumedRefreshScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\SharedConfigurationRefusedScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\SharedConfigurationResumeScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\SilentAfterRefreshScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\UnadoptableSharedConfigurationScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\UndefinedAttributeScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\UnreadableAccessRuleScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\UnreadableLimitRuleScenario;

/**
 * The shared configuration a replica syncs from its provider, and what it serves from it.
 */
trait ReplicaSharedConfigurationTestsTrait
{
    private const SHARED_SECTIONS = [
        ConfigDn::Limits,
        ConfigDn::Auth,
        ConfigDn::Password,
        ConfigDn::Replication,
        ConfigDn::Nodes,
    ];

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

    public function test_the_provider_keeps_the_mechanism_its_replica_binds_with_and_the_replica_drops_another(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--secure-upstream',
                '--scram-bind',
            ],
        );
        $this->waitForReplicaServing();

        $refusedCode = $this->turnOffOnProvider('SCRAM-SHA-256');
        $offeredBefore = $this->replicaOffersPlain();
        $acceptedCode = $this->turnOffOnProvider('PLAIN');

        self::assertSame(
            [ResultCode::UNWILLING_TO_PERFORM, true, null, true],
            [
                $refusedCode,
                $offeredBefore,
                $acceptedCode,
                $this->pollUntil(fn(): bool => !$this->replicaOffersPlain()),
            ],
        );
    }

    public function test_the_providers_scram_secret_reaches_the_replica(): void
    {
        $provided = $this->asProviderManager(
            static fn(LdapClient $manager): ?string => $manager->read(
                ConfigDn::Sasl->value,
                [SaslEntry::SECRET],
            )?->get(SaslEntry::SECRET)?->firstValue(),
        );

        self::assertNotNull($provided);
        self::assertSame(
            $provided,
            $this->waitForReplicaConfig(
                ConfigDn::Sasl->value,
                attributes: [SaslEntry::SECRET],
            )?->get(SaslEntry::SECRET)?->firstValue(),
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

        $this->requestServerShutdown();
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
        $monitor = $this->waitForReplicaMonitor(static fn(Entry $monitor): bool => $monitor
            ->get('sharedSyncState')
            ?->firstValue() === 'stopped');

        $this->requestServerShutdown();
        $output .= $this->waitForServerExit(10.0);

        self::assertSame(
            [
                'connecting',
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

    public function test_a_value_size_raised_on_the_provider_is_the_one_the_replica_holds_a_search_to(): void
    {
        $this->waitForReplicaServing();
        $before = $this->answerToASearchForAValueOf(40_000);
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::Limits->value,
            Change::replace(
                'freeDSxLimitValueBytes',
                '65536',
            ),
        )));

        self::assertSame(
            [
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                true,
            ],
            [
                $before,
                $this->pollUntil(fn(): bool => $this->answerToASearchForAValueOf(40_000) === ResultCode::SUCCESS),
            ],
        );
    }

    public function test_a_new_replica_indexes_its_first_copy_under_the_schemas_it_is_sent(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . AddedSchemaScenario::class,
            ],
        );

        self::assertTrue($this->pollUntil($this->findsAPhoneByAnotherSpelling(...)));
    }

    public function test_a_value_held_before_its_attribute_was_defined_is_found_once_its_schema_arrives(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . UndefinedAttributeScenario::class,
            ],
        );
        self::assertNotNull($this->waitForReplica(UndefinedAttributeScenario::PHONE_DN));

        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . AddedSchemaScenario::class,
                '--keep-db',
                '--idle-timeout=1',
            ],
        );

        self::assertTrue($this->pollUntil($this->findsAPhoneByAnotherSpelling(...)));
    }

    /**
     * @param class-string $scenario
     */
    #[DataProvider('unadoptableProvider')]
    public function test_a_serving_replica_sent_settings_it_cannot_adopt_becomes_unavailable_and_logs_why(
        string $scenario,
    ): void {
        $this->storeSharedConfiguration();
        $output = $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . $scenario,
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

    /**
     * @return iterable<string, array{class-string}>
     */
    public static function unadoptableProvider(): iterable
    {
        yield 'a section holding a value it does not accept' => [UnadoptableSharedConfigurationScenario::class];
        yield 'an access rule denying a right it does not know' => [UnreadableAccessRuleScenario::class];
        yield 'a search limit rule holding a limit it does not know' => [UnreadableLimitRuleScenario::class];
    }

    public function test_a_replica_restarted_after_a_cut_off_refresh_is_unavailable_until_one_completes(): void
    {
        $isCutOff = $this->startCutOffDuringRefresh();
        $servesDuring = $this->replicaServes();

        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--keep-db',
                '--provider-down',
            ],
        );
        $servesPartial = $this->replicaServes();

        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . SilentAfterRefreshScenario::class,
                '--keep-db',
            ],
        );

        self::assertSame(
            [
                true,
                true,
                false,
                true,
            ],
            [
                $isCutOff,
                $servesDuring,
                $servesPartial,
                $this->pollUntil($this->replicaServes(...)),
            ],
        );
    }

    public function test_a_reload_after_a_cut_off_refresh_is_refused_and_the_replica_keeps_serving(): void
    {
        $isCutOff = $this->startCutOffDuringRefresh();
        $this->signalReload();
        $this->waitForServerOutput(ServerEvent::ReloadFailed->messageTemplate());

        self::assertSame(
            [
                true,
                true,
            ],
            [
                $isCutOff,
                $this->replicaServes(),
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

    /**
     * Finds one only when its number was indexed under the rule its schema names.
     */
    private function findsAPhoneByAnotherSpelling(): bool
    {
        $isFound = false;

        try {
            $this->resultCodeOf(static function (LdapClient $client) use (&$isFound): void {
                $client->bind(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                );
                $isFound = $client->search(Operations::search(Filters::equal(
                    'acmePhone',
                    '555-1234',
                ))->base('dc=foo,dc=bar'))->count() > 0;
            });
        } catch (ConnectionException) {
            // The replica closes a connection made before it uses the schema.
            return false;
        }

        return $isFound;
    }

    /**
     * @return ?int the result code it was refused with, or null when it was accepted
     */
    private function turnOffOnProvider(string $mechanism): ?int
    {
        return $this->asProviderManager(static function (LdapClient $manager) use ($mechanism): ?int {
            try {
                $manager->sendAndReceive(Operations::modify(
                    ConfigDn::Auth->value,
                    Change::delete(
                        'freeDSxAuthSaslMechanism',
                        $mechanism,
                    ),
                ));

                return null;
            } catch (OperationException $e) {
                return $e->getCode();
            }
        });
    }

    private function replicaOffersPlain(): bool
    {
        $client = $this->buildClient('tcp');

        try {
            return $client->read(
                '',
                ['supportedSaslMechanisms'],
            )?->get('supportedSaslMechanisms')?->has('PLAIN') === true;
        } finally {
            $client->unbind();
        }
    }

    private function answerToASearchForAValueOf(int $bytes): int
    {
        return $this->resultCodeOf(static function (LdapClient $client) use ($bytes): void {
            $client->bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            );
            $client->search(Operations::search(Filters::equal(
                'description',
                str_repeat(
                    'x',
                    $bytes,
                ),
            ))->base('dc=foo,dc=bar'));
        });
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
     * Starts on a complete copy that a refresh then changes part of, returning whether the copy was left incomplete.
     */
    private function startCutOffDuringRefresh(): bool
    {
        $this->storeSharedConfiguration();
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scripted-provider=' . InterruptedSharedConfigurationScenario::class,
                '--keep-db',
                '--log',
            ],
        );

        return $this->pollUntil(fn(): bool => $this->waitForReplicaConfig(
            ConfigDn::Sync->value,
            attributes: ['freeDSxSyncComplete'],
        )?->has('freeDSxSyncComplete') === false);
    }
}
