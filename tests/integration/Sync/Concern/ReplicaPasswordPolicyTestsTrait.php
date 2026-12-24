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
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Schema\Definition\PasswordPolicyOid;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;

/**
 * The password policy state a replica keeps locally for the accounts it binds.
 */
trait ReplicaPasswordPolicyTestsTrait
{
    private const LOCKME_DN = 'cn=lockme,ou=people,dc=foo,dc=bar';

    private const STRICT_DN = 'cn=strict,' . ConfigDn::PasswordPolicies->value;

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

    public function test_a_default_policy_changed_on_the_provider_applies_on_the_replica_without_a_restart(): void
    {
        $lockme = 'cn=lockme,ou=people,dc=foo,dc=bar';
        $this->createServerProcess(
            'tcp',
            static::runnerArgs(),
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        self::assertNotNull($this->waitForReplica($lockme));

        $this->asProviderManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::modify(
            ConfigDn::DefaultPasswordPolicy->value,
            Change::replace(
                'pwdMaxFailure',
                '1',
            ),
        )));
        self::assertSame(
            '1',
            $this->waitForReplicaConfigValue(
                ConfigDn::DefaultPasswordPolicy->value,
                'pwdMaxFailure',
                '1',
            ),
        );

        $this->assertBind(
            $lockme,
            'wrong',
            false,
        );
        $this->assertBind(
            $lockme,
            '12345',
            false,
        );
    }

    public function test_a_shared_policy_recreated_and_reassigned_on_the_provider_governs_the_account_on_the_replica(): void
    {
        $this->createServerProcess(
            'tcp',
            static::runnerArgs(),
        );
        $this->waitForReplicaServing();
        $this->waitForReplicaReady();
        $this->addStrictPolicyOnProvider();
        $this->assignOnProvider('assigned');
        self::assertNotNull($this->waitForReplicaConfig(self::STRICT_DN));

        $this->writeToProvider(static function (LdapClient $provider): void {
            $provider->sendAndReceive(Operations::modify(
                self::LOCKME_DN,
                Change::reset(PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY),
            ));
        });
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->delete(self::STRICT_DN));
        $this->addStrictPolicyOnProvider();
        $this->assignOnProvider('reassigned');

        $this->assertStrictPolicyLocksOnReplica('reassigned');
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

    /**
     * A policy locking after one failure, where the default allows two.
     */
    private function addStrictPolicyOnProvider(): void
    {
        $this->asProviderManager(static fn(LdapClient $manager) => $manager->create(Entry::fromArray(
            self::STRICT_DN,
            [
                'objectClass' => ['freeDSxServerConfig', 'pwdPolicy'],
                'cn' => 'strict',
                'pwdAttribute' => 'userPassword',
                'pwdLockout' => 'TRUE',
                'pwdMaxFailure' => '1',
            ],
        )));
    }

    /**
     * Assigns the policy, marking the account to tell when the replica has received the change.
     */
    private function assignOnProvider(string $marker): void
    {
        $this->writeToProvider(static function (LdapClient $provider) use ($marker): void {
            $provider->sendAndReceive(Operations::modify(
                self::LOCKME_DN,
                Change::replace(
                    PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
                    self::STRICT_DN,
                ),
                Change::replace(
                    'description',
                    $marker,
                ),
            ));
        });
    }

    private function assertStrictPolicyLocksOnReplica(string $marker): void
    {
        $uuid = $this->asProviderManager(static fn(LdapClient $manager): ?string => $manager->read(
            self::STRICT_DN,
            ['entryUUID'],
        )?->get('entryUUID')?->firstValue());
        self::assertIsString($uuid);

        self::assertSame(
            [
                $uuid,
                $marker,
                self::STRICT_DN,
            ],
            [
                $this->waitForReplicaConfigValue(
                    self::STRICT_DN,
                    'entryUUID',
                    $uuid,
                ),
                $this->waitForReplicaConfigValue(
                    self::LOCKME_DN,
                    'description',
                    $marker,
                ),
                $this->waitForReplicaConfigValue(
                    self::LOCKME_DN,
                    PasswordPolicyOid::NAME_FREEDSX_PASSWORD_POLICY,
                    self::STRICT_DN,
                ),
            ],
        );
        $this->assertBind(
            self::LOCKME_DN,
            'wrong',
            false,
        );
        $this->assertBind(
            self::LOCKME_DN,
            '12345',
            false,
        );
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
}
