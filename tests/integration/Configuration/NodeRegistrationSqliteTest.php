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

use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\StoredConfigurationTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

/**
 * Registers a node offline against a database the provider has served from, as a scripted setup would.
 */
final class NodeRegistrationSqliteTest extends TestCase
{
    use StoredConfigurationTrait;

    private const NODE_DN = 'cn=edge1,' . ConfigDn::Nodes->value;

    private const NODE_LDIF = <<<LDIF
        dn: cn=edge1,cn=nodes,cn=shared
        changetype: add
        objectClass: freeDSxNode
        freeDSxNodeRole: read-only
        userPassword: a-node-secret-long-enough-for-a-node
        LDIF;

    private const SHORT_PASSWORD_LDIF = <<<LDIF
        dn: cn=edge1,cn=nodes,cn=shared
        changetype: add
        objectClass: freeDSxNode
        freeDSxNodeRole: read-only
        userPassword: a-node-secret
        LDIF;

    private const PRE_HASHED_LDIF = <<<LDIF
        dn: cn=edge1,cn=nodes,cn=shared
        changetype: add
        objectClass: freeDSxNode
        freeDSxNodeRole: read-only
        userPassword: {BCRYPT}\$2y\$04\$U2vBd4pKm/BL9yMBji4/HeI/79jBzqZqOksknDioGB4Mg.FuaUuuG
        LDIF;

    private const NEW_DESCRIPTION_LDIF = <<<LDIF
        dn: cn=edge1,cn=nodes,cn=shared
        changetype: modify
        replace: description
        description: the edge replica
        -
        LDIF;

    private const NEW_PASSWORD_LDIF = <<<LDIF
        dn: cn=edge1,cn=nodes,cn=shared
        changetype: modify
        replace: userPassword
        userPassword: another-node-secret-long-enough-for-a-node
        -
        LDIF;

    protected function setUp(): void
    {
        $this->start($this->options('dc1'));
    }

    public function test_a_node_registered_offline_is_kept_by_the_next_start(): void
    {
        $this->replayOnProvider(self::NODE_LDIF);

        $this->start($this->options('dc1'));

        self::assertSame(
            ['read-only'],
            $this->stored(self::NODE_DN)?->get('freeDSxNodeRole')?->getValues(),
        );
    }

    public function test_registering_a_node_offline_and_changing_its_password_each_record_the_change(): void
    {
        $this->replayOnProvider(self::NODE_LDIF);
        $registered = $this->changedTime();

        $this->replayOnProvider(self::NEW_PASSWORD_LDIF);

        self::assertNotNull($registered);
        self::assertGreaterThan(
            $registered,
            $this->changedTime(),
        );
    }

    public function test_seeding_a_node_is_refused(): void
    {
        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        (new LdapServer($this->options('dc1')))->seed(new StringLdifLoader(self::NODE_LDIF));
    }

    public function test_a_replica_cannot_register_a_node_offline(): void
    {
        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        $this->replay(
            self::NODE_LDIF,
            $this->defaultOptions()->setReplicationConfig(TestServerOptions::replicaRole()),
        );
    }

    public function test_a_node_registered_offline_with_a_pre_hashed_password_is_refused(): void
    {
        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A node password cannot be supplied pre-hashed');

        $this->replayOnProvider(self::PRE_HASHED_LDIF);
    }

    public function test_a_node_registered_offline_with_a_password_shorter_than_a_node_secret_is_refused(): void
    {
        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
        $this->expectExceptionMessage('A node password must be at least 32 characters');

        $this->replayOnProvider(self::SHORT_PASSWORD_LDIF);
    }

    public function test_a_node_stored_below_the_minimum_hash_cost_keeps_taking_unrelated_changes(): void
    {
        $this->replay(
            self::NODE_LDIF,
            $this->options(
                'dc1',
                new PasswordHashLimits(minBcryptCost: 4),
                PasswordStorage::bcrypt(4),
            ),
        );
        $stored = $this->stored(self::NODE_DN)?->get('userPassword')?->getValues();

        $this->replayOnProvider(self::NEW_DESCRIPTION_LDIF);

        $node = $this->stored(self::NODE_DN);
        self::assertNotNull($node);
        self::assertSame(
            ['the edge replica'],
            $node->get('description')?->getValues(),
        );
        self::assertSame(
            $stored,
            $node->get('userPassword')?->getValues(),
        );
    }

    public function test_a_provider_given_another_id_is_registered_beside_its_old_one(): void
    {
        $this->start($this->options('dc2'));

        self::assertSame(
            [true, true],
            [
                $this->stored('cn=dc1,' . ConfigDn::Nodes->value) !== null,
                $this->stored('cn=dc2,' . ConfigDn::Nodes->value) !== null,
            ],
        );
    }

    private function replayOnProvider(string $ldif): void
    {
        $this->replay(
            $ldif,
            $this->options('dc1'),
        );
    }

    private function changedTime(): ?string
    {
        return $this->stored(self::NODE_DN)?->get('pwdChangedTime')?->firstValue();
    }

    private function options(
        string $id,
        PasswordHashLimits $limits = new PasswordHashLimits(),
        ?PasswordStorage $storage = null,
    ): ServerOptions {
        return new ServerOptions(
            databaseConfig: TestServerOptions::database($this->database->config()),
            replicationConfig: ReplicationConfig::forProvider(new NodeId($id)),
            passwordConfig: new PasswordConfig(
                $limits,
                storage: $storage,
            ),
        );
    }
}
