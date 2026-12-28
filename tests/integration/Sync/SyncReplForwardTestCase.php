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

use DateTimeImmutable;
use DateTimeZone;
use FreeDSx\Asn1\Asn1;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Control\PwdPolicyError;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Operation\Request\PasswordModifyRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\Definition\GeneralizedTime;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Utility\Uuid;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ProviderPasswordPolicyTrait;
use Tests\Integration\FreeDSx\Ldap\Sync\Concern\ReplicaServingTrait;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Command\SyncOptionGroup;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\TestWorker;
use Throwable;

/**
 * A read-only replica that forwards its ppolicy bind-state to the provider it mirrors over RFC 4533.
 */
abstract class SyncReplForwardTestCase extends ServerTestCase
{
    use PcntlRunnerTrait;
    use ProviderPasswordPolicyTrait;
    use RawClientQueueTrait;
    use ReplicaServingTrait;

    private const PWD_LOCKED_TIME = 'pwdAccountLockedTime';

    private const PWD_UNLOCKED_TIME = 'pwdAccountUnlockedTime';

    private const PWD_FAILURE_TIME = 'pwdFailureTime';

    private const PWD_CHANGED_TIME = 'pwdChangedTime';

    private const PWD_LAST_SUCCESS = 'pwdLastSuccess';

    private const PWD_GRACE_USE_TIME = 'pwdGraceUseTime';

    /**
     * What the server keeps when the policy names no maximum of its own.
     */
    private const RETAINED_FAILURES = 16;

    private const BRIEF_FAILURE_COUNT_INTERVAL = 3;

    public function setUp(): void
    {
        $this->setServerMode('ldap-replica');

        parent::setUp();
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
    }

    public function test_replica_bind_failures_roll_up_to_a_global_lock_on_the_provider(): void
    {
        $dn = 'cn=lockme,ou=people,dc=foo,dc=bar';
        self::assertNotNull($this->waitForReplica($dn));
        self::assertFalse($this->providerHasLock($dn));

        // Two failed binds on the replica reach the local threshold and queue the failures for forward.
        $this->tryReplicaBind($dn, 'wrong');
        $this->tryReplicaBind($dn, 'wrong');

        // The forwarded failures roll up on the provider and lock the account globally.
        self::assertTrue(
            $this->pollUntil(fn(): bool => $this->providerHasLock($dn)),
            'The replica failures should forward and lock the account on the provider.',
        );
    }

    public function test_a_replica_forwards_again_once_its_node_is_registered_anew(): void
    {
        $dn = 'cn=reregistered,ou=people,dc=foo,dc=bar';
        $this->createAccountOnProvider($dn);
        self::assertNotNull($this->waitForReplica($dn));
        // A first forward leaves the replica holding a session the re-registration then revokes.
        self::assertNull($this->replicaBindFailure(
            $dn,
            'oldpass',
        ));
        self::assertTrue($this->pollUntil(fn(): bool => $this->timeOnProvider(
            $dn,
            self::PWD_LAST_SUCCESS,
        ) !== null));

        $this->asProviderManager(static function (LdapClient $manager): void {
            $manager->delete(SyncOptionGroup::REPLICA_DN);
            $manager->create(NodeFixture::registration(
                SyncOptionGroup::REPLICA_DN,
                SyncOptionGroup::REPLICA_PASSWORD,
            ));
        });
        $this->tryReplicaBind(
            $dn,
            'wrong',
        );
        $this->tryReplicaBind(
            $dn,
            'wrong',
        );

        self::assertTrue(
            $this->pollUntil(fn(): bool => $this->providerHasLock($dn)),
            'A replica whose forwarding session was revoked should bind again and forward.',
        );
    }

    public function test_failures_on_a_replica_count_with_those_the_provider_holds(): void
    {
        $dn = 'cn=failreplica,ou=failreplica,ou=people,dc=foo,dc=bar';
        $this->createPolicyOnProvider(
            'failreplica',
            [
                'pwdLockout' => 'TRUE',
                'pwdMaxFailure' => '3',
            ],
        );
        $this->createAccountOnProvider($dn);
        self::assertNotNull($this->waitForReplica($dn));

        $this->tryReplicaBind(
            $dn,
            'wrong',
        );
        $this->tryReplicaBind(
            $dn,
            'wrong',
        );
        self::assertTrue($this->pollUntil(fn(): bool => count($this->valuesOnProvider(
            $dn,
            self::PWD_FAILURE_TIME,
        )) === 2));
        self::assertTrue($this->waitForReplicaToCatchUp($dn));

        self::assertSame(
            [
                ResultCode::INVALID_CREDENTIALS,
                'Invalid credentials.',
                PwdPolicyError::ACCOUNT_LOCKED,
            ],
            $this->policyBind(
                $dn,
                'wrong',
            ),
        );
        self::assertSame(
            '49 (Unable to bind to LDAP. Invalid credentials.)',
            $this->replicaBindFailure(
                $dn,
                'oldpass',
            ),
        );
        self::assertTrue($this->pollUntil(fn(): bool => $this->providerHasLock($dn)));
        self::assertCount(
            3,
            $this->valuesOnProvider(
                $dn,
                self::PWD_FAILURE_TIME,
            ),
        );
    }

    public function test_a_password_reset_on_the_provider_retires_the_replica_local_lock(): void
    {
        $dn = 'cn=resetme,ou=people,dc=foo,dc=bar';
        self::assertNotNull($this->waitForReplica($dn));

        $this->tryReplicaBind($dn, 'wrong');
        $this->tryReplicaBind($dn, 'wrong');

        // Let the forward fully apply so the reset below does not race an in-flight forward.
        self::assertTrue(
            $this->pollUntil(fn(): bool => $this->providerHasLock($dn)),
            'The account should first lock on the provider via forward.',
        );
        $forwardedFailures = $this->valuesOnProvider(
            $dn,
            self::PWD_FAILURE_TIME,
        );

        // An admin reset on the provider advances pwdChangedTime and clears the lockout.
        $this->resetPasswordOnProvider($dn, 'newpass');
        self::assertTrue(
            $this->pollUntil(fn(): bool => !$this->providerHasLock($dn)),
            'The provider reset should clear the lock.',
        );

        // The reset replicates back; the replica supersedes its local lock and accepts the new password.
        $lastBindFailure = null;
        $retired = $this->pollUntil(function () use ($dn, &$lastBindFailure): bool {
            $lastBindFailure = $this->replicaBindFailure(
                $dn,
                'newpass',
            );

            return $lastBindFailure === null;
        });
        self::assertTrue(
            $retired,
            'The replica should retire its local lock once the reset replicates. '
                . $this->describeLockState(
                    $dn,
                    $lastBindFailure,
                    $forwardedFailures,
                ),
        );
    }

    public function test_a_deleted_accounts_failures_are_not_forwarded_to_an_account_recreated_at_its_dn(): void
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
        $this->tryReplicaBind($dn, 'wrong');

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
        self::assertTrue(
            $this->pollUntil(fn(): bool => $this->tryReadFromReplica($dn)?->get('sn')?->firstValue() === 'Recreated'),
            'The recreated account should replicate.',
        );
        $this->tryReplicaBind($dn, 'wrong');

        // Once the recreated account's own failure is forwarded, it is the only one the provider holds for it.
        self::assertTrue(
            $this->pollUntil(fn(): bool => $this->valuesOnProvider(
                $dn,
                self::PWD_FAILURE_TIME,
            ) !== []),
            'The recreated account\'s own failure should forward.',
        );
        self::assertCount(
            1,
            $this->valuesOnProvider(
                $dn,
                self::PWD_FAILURE_TIME,
            ),
        );
        self::assertFalse($this->providerHasLock($dn));
    }

    public function test_a_forward_naming_an_unknown_uuid_applies_nowhere(): void
    {
        $before = $this->lockedDNsOnProvider();

        $client = $this->providerClient();

        try {
            $client->bind(
                SyncOptionGroup::REPLICA_DN,
                SyncOptionGroup::REPLICA_PASSWORD,
            );
            $client->sendAndReceive(new ForwardPasswordPolicyStateRequest(
                Uuid::v4(),
                [
                    new DateTimeImmutable('-2 seconds', new DateTimeZone('UTC')),
                    new DateTimeImmutable('-1 second', new DateTimeZone('UTC')),
                ],
            ));
        } finally {
            $this->quietUnbind($client);
        }

        self::assertSame(
            $before,
            $this->lockedDNsOnProvider(),
            'A forward for a UUID the primary does not hold must lock nothing.',
        );
    }

    public function test_a_forward_beyond_the_record_limit_stores_only_what_is_retained(): void
    {
        $dn = 'cn=carol,ou=people,dc=foo,dc=bar';
        $uuid = $this->uuidOnProvider($dn);
        self::assertNotNull($uuid);

        $times = [];
        for ($i = 40; $i > 0; $i--) {
            $times[] = new DateTimeImmutable(
                "-{$i} seconds",
                new DateTimeZone('UTC'),
            );
        }

        $client = $this->providerClient();

        try {
            $client->bind(
                SyncOptionGroup::REPLICA_DN,
                SyncOptionGroup::REPLICA_PASSWORD,
            );
            $client->sendAndReceive(new ForwardPasswordPolicyStateRequest(
                $uuid,
                $times,
            ));
        } finally {
            $this->quietUnbind($client);
        }

        // With no maximum in the policy, retention falls to the server's own bound.
        self::assertCount(
            self::RETAINED_FAILURES,
            $this->valuesOnProvider(
                $dn,
                self::PWD_FAILURE_TIME,
            ),
        );
    }

    public function test_a_forward_with_a_malformed_uuid_is_refused(): void
    {
        $client = $this->providerClient();

        try {
            $client->bind(
                SyncOptionGroup::REPLICA_DN,
                SyncOptionGroup::REPLICA_PASSWORD,
            );

            $this->expectException(OperationException::class);
            $this->expectExceptionCode(ResultCode::PROTOCOL_ERROR);

            $client->sendAndReceive(
                (new ExtendedRequest(ExtendedRequest::OID_PPOLICY_STATE_FORWARD))
                    ->setValue(Asn1::sequence(
                        Asn1::octetString('not-a-uuid'),
                        Asn1::setOf(),
                    )),
            );
        } finally {
            $this->quietUnbind($client);
        }
    }

    public function test_a_forward_for_the_providers_administrator_is_acknowledged_but_not_applied(): void
    {
        $admin = 'cn=admin,dc=foo,dc=bar';
        $user = 'cn=forwardcontrol,ou=people,dc=foo,dc=bar';

        $adminUuid = $this->uuidOnProvider($admin);
        $userUuid = $this->createAccountOnProvider($user);
        self::assertNotNull($adminUuid);

        $this->forwardFailuresToProvider(
            $adminUuid,
            $this->timeOnProvider(
                $admin,
                self::PWD_CHANGED_TIME,
            ),
        );
        $this->forwardFailuresToProvider(
            $userUuid,
            $this->timeOnProvider(
                $user,
                self::PWD_CHANGED_TIME,
            ),
        );

        $adminFailures = $this->valuesOnProvider(
            $admin,
            self::PWD_FAILURE_TIME,
        );
        $userFailures = $this->valuesOnProvider(
            $user,
            self::PWD_FAILURE_TIME,
        );

        self::assertSame(
            [false, true],
            [
                $adminFailures !== [],
                $userFailures !== [],
            ],
        );
    }

    public function test_a_replica_charges_no_failure_to_an_account_it_holds_no_password_for(): void
    {
        $account = 'cn=nopassword,ou=people,dc=foo,dc=bar';
        $control = 'cn=nopasswordcontrol,ou=people,dc=foo,dc=bar';
        $this->writeToProvider(static function (LdapClient $provider) use ($account): void {
            $provider->create(Entry::fromArray(
                $account,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => 'nopassword',
                    'sn' => 'Forward',
                ],
            ));
        });
        $this->createAccountOnProvider($control);
        self::assertNotNull($this->waitForReplica($account));
        self::assertNotNull($this->waitForReplica($control));

        $this->tryReplicaBind(
            $account,
            'wrong',
        );
        $this->tryReplicaBind(
            $account,
            'wrong',
        );
        $this->tryReplicaBind(
            $control,
            'wrong',
        );
        $controlForwarded = $this->pollUntil(fn(): bool => $this->valuesOnProvider(
            $control,
            self::PWD_FAILURE_TIME,
        ) !== []);

        self::assertSame(
            [true, []],
            [
                $controlForwarded,
                $this->valuesOnProvider(
                    $account,
                    self::PWD_FAILURE_TIME,
                ),
            ],
        );
    }

    public function test_a_forward_for_an_entry_outside_the_grant_is_refused_even_when_it_would_write_nothing(): void
    {
        $dn = 'cn=outsideforward,dc=other,dc=test';
        $uuid = $this->createAccountOnProvider($dn);
        self::assertNotNull($this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        ));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

        $this->forwardFailuresToProvider(
            $uuid,
            null,
        );
    }

    public function test_a_forward_observed_under_a_password_since_reset_is_dropped(): void
    {
        $dn = 'cn=staleforward,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);
        $before = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        );

        $this->resetPasswordOnProvider(
            $dn,
            'newpass',
        );
        self::assertNotEquals(
            $before,
            $this->timeOnProvider(
                $dn,
                self::PWD_CHANGED_TIME,
            ),
        );

        $this->forwardFailuresToProvider(
            $uuid,
            $before,
        );

        self::assertSame(
            [],
            $this->valuesOnProvider(
                $dn,
                self::PWD_FAILURE_TIME,
            ),
        );
        self::assertFalse($this->providerHasLock($dn));
    }

    public function test_a_forward_observed_under_the_current_password_locks_the_account(): void
    {
        $dn = 'cn=currentforward,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);

        $this->resetPasswordOnProvider(
            $dn,
            'newpass',
        );
        $current = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        );
        self::assertNotNull($current);

        $this->forwardFailuresToProvider(
            $uuid,
            $current,
        );

        self::assertTrue($this->providerHasLock($dn));
    }

    public function test_failures_forwarded_from_before_an_unlock_do_not_lock_the_account_again(): void
    {
        $dn = 'cn=lateforward,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);
        $version = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        );
        $now = new DateTimeImmutable(
            'now',
            new DateTimeZone('UTC'),
        );
        $failures = [
            $now->modify('-200000 microseconds'),
            $now,
        ];
        $this->forwardToProvider(
            $uuid,
            $failures,
            $version,
        );
        self::assertTrue($this->providerHasLock($dn));

        $this->unlockOnProvider($dn);
        $this->forwardToProvider(
            $uuid,
            $failures,
            $version,
        );

        self::assertFalse($this->providerHasLock($dn));
    }

    public function test_failures_forwarded_from_after_an_unlock_lock_the_account_again(): void
    {
        $dn = 'cn=relocked,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);
        $version = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        );
        $this->forwardFailuresToProvider(
            $uuid,
            $version,
        );
        $this->unlockOnProvider($dn);
        $unlockedAt = $this->timeOnProvider(
            $dn,
            self::PWD_UNLOCKED_TIME,
        );
        self::assertNotNull($unlockedAt);

        $this->forwardToProvider(
            $uuid,
            [
                $unlockedAt->modify('+100 microseconds'),
                $unlockedAt->modify('+200 microseconds'),
            ],
            $version,
        );

        self::assertTrue($this->providerHasLock($dn));
    }

    public function test_an_unlock_on_the_provider_carries_its_time_to_the_replica(): void
    {
        $dn = 'cn=unlockreplicated,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);
        $this->forwardFailuresToProvider(
            $uuid,
            $this->timeOnProvider(
                $dn,
                self::PWD_CHANGED_TIME,
            ),
        );
        $this->unlockOnProvider($dn);
        $unlockedAt = $this->timeOnProvider(
            $dn,
            self::PWD_UNLOCKED_TIME,
        );
        self::assertNotNull($unlockedAt);

        $expected = $unlockedAt->format('U.u');

        self::assertTrue($this->pollUntil(fn(): bool => $this->timeOnReplica(
            $dn,
            self::PWD_UNLOCKED_TIME,
        )?->format('U.u') === $expected));
    }

    public function test_a_forward_after_the_failure_count_interval_leaves_the_lock_in_force(): void
    {
        $dn = 'cn=brieflock,ou=brief,ou=people,dc=foo,dc=bar';
        $this->createPolicyOnProvider(
            'brief',
            [
                'pwdLockout' => 'TRUE',
                'pwdMaxFailure' => '2',
                'pwdFailureCountInterval' => (string) self::BRIEF_FAILURE_COUNT_INTERVAL,
                'pwdLockoutDuration' => '300',
            ],
        );
        $uuid = $this->createAccountOnProvider($dn);
        $version = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        );

        $this->forwardFailuresToProvider(
            $uuid,
            $version,
        );
        self::assertTrue($this->providerHasLock($dn));

        usleep((self::BRIEF_FAILURE_COUNT_INTERVAL + 1) * 1_000_000);
        $this->forwardFailuresToProvider(
            $uuid,
            $version,
            1,
        );

        self::assertCount(
            1,
            $this->valuesOnProvider(
                $dn,
                self::PWD_FAILURE_TIME,
            ),
        );
        self::assertTrue($this->providerHasLock($dn));
    }

    public function test_a_forwarded_lock_takes_the_time_of_the_failure_that_trips_it(): void
    {
        $dn = 'cn=trippedlock,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);
        $now = new DateTimeImmutable(
            'now',
            new DateTimeZone('UTC'),
        );

        $this->forwardToProvider(
            $uuid,
            [
                $now->modify('-1 second'),
                $now->modify('-3 seconds'),
                $now->modify('-2 seconds'),
            ],
            $this->timeOnProvider(
                $dn,
                self::PWD_CHANGED_TIME,
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($now->modify('-2 seconds'))],
            $this->valuesOnProvider(
                $dn,
                self::PWD_LOCKED_TIME,
            ),
        );
    }

    public function test_a_late_forward_locks_on_failures_within_the_count_interval_of_each_other(): void
    {
        $dn = 'cn=lateforward,ou=late,ou=people,dc=foo,dc=bar';
        $this->createPolicyOnProvider(
            'late',
            [
                'pwdLockout' => 'TRUE',
                'pwdMaxFailure' => '2',
                'pwdFailureCountInterval' => '60',
                'pwdLockoutDuration' => '300',
            ],
        );
        $uuid = $this->createAccountOnProvider($dn);
        $now = new DateTimeImmutable(
            'now',
            new DateTimeZone('UTC'),
        );

        $this->forwardToProvider(
            $uuid,
            [
                $now->modify('-70 seconds'),
                $now->modify('-65 seconds'),
            ],
            $this->timeOnProvider(
                $dn,
                self::PWD_CHANGED_TIME,
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($now->modify('-65 seconds'))],
            $this->valuesOnProvider(
                $dn,
                self::PWD_LOCKED_TIME,
            ),
        );
    }

    public function test_a_forwarded_success_between_the_failures_of_a_lock_ends_it(): void
    {
        $dn = 'cn=successbetween,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);
        $version = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        );
        $now = new DateTimeImmutable(
            'now',
            new DateTimeZone('UTC'),
        );

        $this->forwardToProvider(
            $uuid,
            [
                $now->modify('-3 seconds'),
                $now->modify('-1 second'),
            ],
            $version,
        );
        self::assertTrue($this->providerHasLock($dn));

        $this->forwardToProvider(
            $uuid,
            [],
            $version,
            lastSuccess: $now->modify('-2 seconds'),
        );

        self::assertFalse($this->providerHasLock($dn));
    }

    public function test_a_forward_counts_again_from_the_lapse_of_a_lock_it_would_have_set(): void
    {
        $dn = 'cn=lapsedtrip,ou=lapse,ou=people,dc=foo,dc=bar';
        $this->createPolicyOnProvider(
            'lapse',
            [
                'pwdLockout' => 'TRUE',
                'pwdMaxFailure' => '2',
                'pwdLockoutDuration' => '10',
            ],
        );
        $uuid = $this->createAccountOnProvider($dn);
        $now = new DateTimeImmutable(
            'now',
            new DateTimeZone('UTC'),
        );

        $this->forwardToProvider(
            $uuid,
            [
                $now->modify('-30 seconds'),
                $now->modify('-29 seconds'),
                $now->modify('-2 seconds'),
                $now->modify('-1 second'),
            ],
            $this->timeOnProvider(
                $dn,
                self::PWD_CHANGED_TIME,
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($now->modify('-1 second'))],
            $this->valuesOnProvider(
                $dn,
                self::PWD_LOCKED_TIME,
            ),
        );
    }

    public function test_a_forwarded_success_and_the_failures_after_it_restamp_the_lock(): void
    {
        $dn = 'cn=restamped,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);
        $version = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        );
        $now = new DateTimeImmutable(
            'now',
            new DateTimeZone('UTC'),
        );

        $this->forwardToProvider(
            $uuid,
            [
                $now->modify('-6 seconds'),
                $now->modify('-5 seconds'),
            ],
            $version,
        );
        $this->forwardToProvider(
            $uuid,
            [
                $now->modify('-3 seconds'),
                $now->modify('-2 seconds'),
            ],
            $version,
            lastSuccess: $now->modify('-4 seconds'),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($now->modify('-2 seconds'))],
            $this->valuesOnProvider(
                $dn,
                self::PWD_LOCKED_TIME,
            ),
        );
    }

    public function test_failures_after_a_forwarded_success_lock_again_once_the_lock_it_ended_has_lapsed(): void
    {
        $dn = 'cn=relapsed,ou=relapse,ou=people,dc=foo,dc=bar';
        $this->createPolicyOnProvider(
            'relapse',
            [
                'pwdLockout' => 'TRUE',
                'pwdMaxFailure' => '2',
                'pwdLockoutDuration' => '5',
            ],
        );
        $uuid = $this->createAccountOnProvider($dn);
        $version = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        );
        $now = new DateTimeImmutable(
            'now',
            new DateTimeZone('UTC'),
        );

        $this->forwardToProvider(
            $uuid,
            [
                $now->modify('-3500 milliseconds'),
                $now->modify('-3 seconds'),
            ],
            $version,
        );
        self::assertTrue($this->providerHasLock($dn));

        usleep(2_500_000);
        $this->forwardToProvider(
            $uuid,
            [
                $now->modify('+500 milliseconds'),
                $now->modify('+1 second'),
            ],
            $version,
            lastSuccess: $now->modify('-2500 milliseconds'),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($now->modify('+1 second'))],
            $this->valuesOnProvider(
                $dn,
                self::PWD_LOCKED_TIME,
            ),
        );
    }

    public function test_forwarded_failures_from_earlier_in_the_second_of_a_provider_success_are_dropped(): void
    {
        $dn = 'cn=beforesuccess,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);
        usleep(1_000_000 - (int) (new DateTimeImmutable())->format('u'));
        $failedAt = new DateTimeImmutable(
            'now',
            new DateTimeZone('UTC'),
        );

        $this->bindOnProvider(
            $dn,
            'oldpass',
        );
        $success = $this->timeOnProvider(
            $dn,
            self::PWD_LAST_SUCCESS,
        );
        self::assertSame(
            $failedAt->format('YmdHis'),
            $success?->format('YmdHis'),
        );

        $this->forwardToProvider(
            $uuid,
            [
                $failedAt,
                $failedAt->modify('+1 microsecond'),
            ],
            $this->timeOnProvider(
                $dn,
                self::PWD_CHANGED_TIME,
            ),
        );

        self::assertSame(
            [],
            $this->valuesOnProvider(
                $dn,
                self::PWD_FAILURE_TIME,
            ),
        );
        self::assertFalse($this->providerHasLock($dn));
    }

    public function test_a_forwarded_failure_at_the_instant_of_a_provider_success_is_dropped(): void
    {
        $dn = 'cn=atsuccess,ou=people,dc=foo,dc=bar';
        $uuid = $this->createAccountOnProvider($dn);
        $this->bindOnProvider(
            $dn,
            'oldpass',
        );
        $success = $this->timeOnProvider(
            $dn,
            self::PWD_LAST_SUCCESS,
        );
        self::assertNotNull($success);

        $this->forwardToProvider(
            $uuid,
            [
                $success,
                $success->modify('+1 microsecond'),
            ],
            $this->timeOnProvider(
                $dn,
                self::PWD_CHANGED_TIME,
            ),
        );

        self::assertSame(
            [GeneralizedTime::formatWithFraction($success->modify('+1 microsecond'))],
            $this->valuesOnProvider(
                $dn,
                self::PWD_FAILURE_TIME,
            ),
        );
        self::assertFalse($this->providerHasLock($dn));
    }

    public function test_forwarded_grace_logins_are_recorded_on_the_provider(): void
    {
        $dn = 'cn=graceforward,ou=graceforward,ou=people,dc=foo,dc=bar';
        $this->createPolicyOnProvider(
            'graceforward',
            ['pwdGraceAuthNLimit' => '2'],
        );
        $uuid = $this->createAccountOnProvider($dn);
        $graceLogins = [
            GeneralizedTime::parse('20260101000500.125000Z'),
            GeneralizedTime::parse('20260101000600.125000Z'),
        ];

        $this->forwardToProvider(
            $uuid,
            [],
            $this->timeOnProvider(
                $dn,
                self::PWD_CHANGED_TIME,
            ),
            $graceLogins,
        );

        self::assertSame(
            [
                '20260101000500.125000Z',
                '20260101000600.125000Z',
            ],
            $this->valuesOnProvider(
                $dn,
                self::PWD_GRACE_USE_TIME,
            ),
        );
    }

    public function test_grace_logins_on_a_replica_count_across_the_cluster(): void
    {
        $dn = 'cn=gracereplica,ou=gracereplica,ou=people,dc=foo,dc=bar';
        $this->createPolicyOnProvider(
            'gracereplica',
            [
                'pwdMaxAge' => '2',
                'pwdGraceAuthNLimit' => '2',
            ],
        );
        $this->createAccountOnProvider($dn);
        $expiredAt = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        )?->modify('+3 seconds');
        self::assertNotNull($expiredAt);
        self::assertNotNull($this->waitForReplica($dn));
        self::assertTrue($this->pollUntil(static fn(): bool => new DateTimeImmutable() > $expiredAt));

        self::assertNull($this->replicaBindFailure(
            $dn,
            'oldpass',
        ));
        self::assertNull($this->replicaBindFailure(
            $dn,
            'oldpass',
        ));
        self::assertTrue($this->pollUntil(fn(): bool => count($this->valuesOnProvider(
            $dn,
            self::PWD_GRACE_USE_TIME,
        )) === 2));

        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->sendAndReceive(Operations::modify(
                $dn,
                Change::replace(
                    'description',
                    'caught up',
                ),
            ));
        });
        self::assertTrue($this->pollUntil(
            fn(): bool => $this->tryReadFromReplica($dn)?->get('description')?->firstValue() === 'caught up',
        ));

        self::assertSame(
            '49 (Unable to bind to LDAP. Password has expired.)',
            $this->replicaBindFailure(
                $dn,
                'oldpass',
            ),
        );
    }

    public function test_grace_logins_on_the_provider_count_on_a_replica(): void
    {
        $dn = 'cn=graceprovider,ou=graceprovider,ou=people,dc=foo,dc=bar';
        $this->createPolicyOnProvider(
            'graceprovider',
            [
                'pwdMaxAge' => '2',
                'pwdGraceAuthNLimit' => '2',
            ],
        );
        $this->createAccountOnProvider($dn);
        $expiredAt = $this->timeOnProvider(
            $dn,
            self::PWD_CHANGED_TIME,
        )?->modify('+3 seconds');
        self::assertNotNull($expiredAt);
        self::assertNotNull($this->waitForReplica($dn));
        self::assertTrue($this->pollUntil(static fn(): bool => new DateTimeImmutable() > $expiredAt));

        $this->bindOnProvider(
            $dn,
            'oldpass',
        );
        self::assertCount(
            1,
            $this->valuesOnProvider(
                $dn,
                self::PWD_GRACE_USE_TIME,
            ),
        );
        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->sendAndReceive(Operations::modify(
                $dn,
                Change::replace(
                    'description',
                    'caught up',
                ),
            ));
        });
        self::assertTrue($this->pollUntil(
            fn(): bool => $this->tryReadFromReplica($dn)?->get('description')?->firstValue() === 'caught up',
        ));

        self::assertNull($this->replicaBindFailure(
            $dn,
            'oldpass',
        ));
        self::assertSame(
            '49 (Unable to bind to LDAP. Password has expired.)',
            $this->replicaBindFailure(
                $dn,
                'oldpass',
            ),
        );
    }

    private function createAccountOnProvider(string $dn): string
    {
        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->create(Entry::fromArray(
                $dn,
                [
                    'objectClass' => 'inetOrgPerson',
                    'cn' => (new Dn($dn))->getRdn()->getValue(),
                    'sn' => 'Forward',
                    'userPassword' => 'oldpass',
                ],
            ));
        });
        $uuid = $this->uuidOnProvider($dn);
        self::assertNotNull($uuid);

        return $uuid;
    }

    /**
     * Forward $count failures from the last second as observed under $version, where two lock under either test policy.
     */
    private function forwardFailuresToProvider(
        string $uuid,
        ?DateTimeImmutable $version,
        int $count = 2,
    ): void {
        $now = new DateTimeImmutable(
            'now',
            new DateTimeZone('UTC'),
        );
        $failures = [];

        for ($i = $count - 1; $i >= 0; $i--) {
            $failures[] = $now->modify(sprintf(
                '-%d microseconds',
                $i * 200_000,
            ));
        }

        $this->forwardToProvider(
            $uuid,
            $failures,
            $version,
        );
    }

    /**
     * @param list<DateTimeImmutable> $failures
     * @param list<DateTimeImmutable> $graceLogins
     */
    private function forwardToProvider(
        string $uuid,
        array $failures,
        ?DateTimeImmutable $version,
        array $graceLogins = [],
        ?DateTimeImmutable $lastSuccess = null,
    ): void {
        $client = $this->providerClient();

        try {
            $client->bind(
                SyncOptionGroup::REPLICA_DN,
                SyncOptionGroup::REPLICA_PASSWORD,
            );
            $client->sendAndReceive(new ForwardPasswordPolicyStateRequest(
                $uuid,
                $failures,
                $lastSuccess,
                $version,
                $graceLogins,
            ));
        } finally {
            $this->quietUnbind($client);
        }
    }

    private function timeOnProvider(
        string $dn,
        string $attribute,
    ): ?DateTimeImmutable {
        $value = $this->asProviderManager(static fn(LdapClient $manager): ?string => $manager->read(
            $dn,
            [$attribute],
        )?->get($attribute)?->firstValue());

        return $value === null
            ? null
            : GeneralizedTime::parse($value);
    }

    /**
     * @return list<string>
     */
    private function lockedDNsOnProvider(): array
    {
        return $this->asProviderManager(static function (LdapClient $manager): array {
            $entries = $manager->search(Operations::search(
                Filters::present(self::PWD_LOCKED_TIME),
                '1.1',
            )->base('ou=people,dc=foo,dc=bar'));

            $entryDNs = [];
            foreach ($entries as $entry) {
                $entryDNs[] = $entry->getDn()->toString();
            }
            sort($entryDNs);

            return $entryDNs;
        });
    }

    private function uuidOnProvider(string $dn): ?string
    {
        return $this->asProviderManager(static fn(LdapClient $manager): ?string => $manager->read(
            $dn,
            ['entryUUID'],
        )?->get('entryUUID')?->firstValue());
    }

    /**
     * @return list<string>
     */
    private function valuesOnProvider(
        string $dn,
        string $attribute,
    ): array {
        $entry = $this->asProviderManager(static fn(LdapClient $manager): ?Entry => $manager->read(
            $dn,
            [$attribute],
        ));

        return array_values($entry?->get($attribute)?->getValues() ?? []);
    }

    private function providerHasLock(string $dn): bool
    {
        try {
            $entry = $this->asProviderManager(static fn(LdapClient $manager): ?Entry => $manager->read(
                $dn,
                [self::PWD_LOCKED_TIME],
            ));

            return $entry?->get(self::PWD_LOCKED_TIME) !== null;
        } catch (Throwable) {
            return false;
        }
    }

    private function bindOnProvider(
        string $dn,
        string $password,
    ): void {
        $client = $this->providerClient();

        try {
            $client->bind(
                $dn,
                $password,
            );
        } finally {
            $this->quietUnbind($client);
        }
    }

    private function resetPasswordOnProvider(
        string $dn,
        string $newPassword,
    ): void {
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->sendAndReceive(new PasswordModifyRequest(
            $dn,
            null,
            $newPassword,
        )));
    }

    private function replicaBindFailure(
        string $dn,
        string $password,
    ): ?string {
        $client = $this->buildClient('tcp');

        try {
            $client->bind(
                $dn,
                $password,
            );

            return null;
        } catch (BindException $e) {
            return $e->getCode() . ' (' . $e->getMessage() . ')';
        } finally {
            $this->quietUnbind($client);
        }
    }

    private function tryReplicaBind(
        string $dn,
        string $password,
    ): void {
        $this->replicaBindFailure(
            $dn,
            $password,
        );
    }

    /**
     * @param list<string> $forwardedFailures
     */
    private function describeLockState(
        string $dn,
        ?string $lastBindFailure,
        array $forwardedFailures,
    ): string {
        return sprintf(
            'Last replica bind: %s. Forwarded failures before the reset: %s. Provider now: %s.',
            $lastBindFailure ?? 'none',
            implode(
                '|',
                $forwardedFailures,
            ),
            $this->policyStateOnProvider($dn),
        );
    }

    private function policyStateOnProvider(string $dn): string
    {
        $attributes = [
            self::PWD_CHANGED_TIME,
            self::PWD_LOCKED_TIME,
            self::PWD_FAILURE_TIME,
        ];
        try {
            $entry = $this->asProviderManager(static fn(LdapClient $manager): ?Entry => $manager->read(
                $dn,
                $attributes,
            ));
        } catch (Throwable $e) {
            return 'unreadable (' . $e->getMessage() . ')';
        }

        return implode(
            ', ',
            array_map(
                static fn(string $name): string => $name . '=' . implode(
                    '|',
                    $entry?->get($name)?->getValues() ?? [],
                ),
                $attributes,
            ),
        );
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

    private function waitForReplicaToCatchUp(string $dn): bool
    {
        $marker = 'caught up ' . bin2hex(random_bytes(4));
        $this->writeToProvider(static function (LdapClient $provider) use ($dn, $marker): void {
            $provider->sendAndReceive(Operations::modify(
                $dn,
                Change::replace(
                    'description',
                    $marker,
                ),
            ));
        });

        return $this->pollUntil(
            fn(): bool => $this->tryReadFromReplica($dn)?->get('description')?->firstValue() === $marker,
        );
    }

    private function tryReadFromReplica(string $dn): ?Entry
    {
        $client = $this->buildClient('tcp');

        try {
            $client->bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            );

            return $client->read($dn);
        } catch (Throwable) {
            return null;
        } finally {
            $this->quietUnbind($client);
        }
    }

    private function unlockOnProvider(string $dn): void
    {
        $this->writeToProvider(static function (LdapClient $provider) use ($dn): void {
            $provider->sendAndReceive(Operations::modify(
                $dn,
                Change::reset(self::PWD_LOCKED_TIME),
            ));
        });
    }

    private function timeOnReplica(
        string $dn,
        string $attribute,
    ): ?DateTimeImmutable {
        try {
            $value = $this->asManager(static fn(LdapClient $manager): ?string => $manager->read(
                $dn,
                [$attribute],
            )?->get($attribute)?->firstValue());
        } catch (Throwable) {
            return null;
        }

        return $value === null
            ? null
            : GeneralizedTime::parse($value);
    }

    /**
     * @param callable(LdapClient): void $write
     */
    private function writeToProvider(callable $write): void
    {
        $provider = $this->providerClient();

        try {
            $provider->bind(
                'cn=admin,dc=foo,dc=bar',
                '12345',
            );
            $write($provider);
        } finally {
            $this->quietUnbind($provider);
        }
    }

    /**
     * Runs the callable on a connection to the provider bound as its manager.
     *
     * @template T
     *
     * @param callable(LdapClient): T $work
     *
     * @return T
     */
    private function asProviderManager(callable $work): mixed
    {
        $manager = $this->providerClient();

        try {
            $manager->bind(
                AuthOptionGroup::MANAGER_DN,
                AuthOptionGroup::MANAGER_PASSWORD,
            );

            return $work($manager);
        } finally {
            $this->quietUnbind($manager);
        }
    }

    private function providerClient(): LdapClient
    {
        return $this->getClient(
            (new ClientOptions())
                ->setPort(TestWorker::port(TestWorker::OFFSET_PROVIDER))
                ->setServers(['127.0.0.1'])
                ->setSslValidateCert(false),
        );
    }

    private function quietUnbind(LdapClient $client): void
    {
        try {
            $client->unbind();
        } catch (Throwable) {
            // The connection may already be gone after a failed or locked bind.
        }
    }
}
