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
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\ReferralException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use Tests\Support\FreeDSx\Ldap\Protocol\TestReferralChaser;
use Tests\Support\FreeDSx\Ldap\Server\Command\AuthOptionGroup;
use Tests\Support\FreeDSx\Ldap\TestWorker;

/**
 * Client writes to the replica being referred to its provider.
 */
trait ReplicaWriteReferralTestsTrait
{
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
}
