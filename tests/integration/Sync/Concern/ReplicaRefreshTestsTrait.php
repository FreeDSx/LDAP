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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\DeletePhaseOnlyScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\PresentThenDeletePhasesScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\ResumedRefreshScenario;
use Tests\Support\FreeDSx\Ldap\Sync\Scripted\SilentAfterRefreshScenario;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * Full and resumed refreshes, restarts and halts of a replica's data sync.
 */
trait ReplicaRefreshTestsTrait
{
    private const CARRIED_ENTRY_CHANGES = __DIR__ . '/../../../resources/changes/replica-carried-entry.ldif';

    private const SHIFTED_UNITS_CHANGES = __DIR__ . '/../../../resources/changes/replica-shifted-units.ldif';

    private const REFRESH_MARKER_CHANGES = __DIR__ . '/../../../resources/changes/replica-refresh-marker.ldif';

    private const RESTORED_PROVIDER_CHANGES = __DIR__ . '/../../../resources/changes/replica-restored-provider.ldif';

    /**
     * The provider's database file, with the files SQLite keeps beside it in WAL mode.
     */
    private const PROVIDER_DATABASE_FILES = [
        'server.sqlite',
        'server.sqlite-wal',
        'server.sqlite-shm',
    ];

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
            // The second one arriving shows the replica saved a checkpoint past the first.
            foreach (['lost', 'lost-second'] as $name) {
                $dn = "cn=$name,ou=people,dc=foo,dc=bar";
                $this->writeToProvider(static function (LdapClient $provider) use ($dn, $name): void {
                    $provider->create(Entry::fromArray(
                        $dn,
                        [
                            'objectClass' => 'inetOrgPerson',
                            'cn' => $name,
                            'sn' => 'Lost',
                        ],
                    ));
                });
                self::assertNotNull($this->waitForReplica($dn));
            }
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

    public function test_a_replica_binding_with_scram_syncs_from_its_provider(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--scram-bind',
            ],
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->create(Entry::fromArray(
                'ou=scram,dc=foo,dc=bar',
                [
                    'objectClass' => 'organizationalUnit',
                    'ou' => 'scram',
                ],
            ));
        });

        self::assertNotNull($this->waitForReplica('ou=scram,dc=foo,dc=bar'));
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

    public function test_a_replica_whose_provider_hides_every_entry_from_it_keeps_its_copy_and_logs_the_failure(): void
    {
        $output = $this->createServerProcess(
            'tcp',
            [
                ...static::runnerArgs(),
                '--keep-db',
                '--sync-base=',
                '--hide-all-from-sync',
                '--reconnect-backoff=0.1',
                '--log',
            ],
        );
        $failed = ServerEvent::ReplicaSyncFailed->messageTemplate();
        $output .= $this->waitForServerOutputCount(
            $failed,
            2,
        );
        $this->waitForReplicaServing();

        self::assertSame(
            [
                true,
                true,
            ],
            [
                str_contains(
                    $output,
                    'The access rules hide every entry this synchronization found.',
                ),
                $this->asManager(static fn(LdapClient $manager): ?Entry => $manager->read(
                    'cn=alice,ou=people,dc=foo,dc=bar',
                )) !== null,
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
}
