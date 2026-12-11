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

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * Registers a node offline against a database the provider has served from, as a scripted setup would.
 */
final class NodeRegistrationSqliteTest extends TestCase
{
    private const NODE_DN = 'cn=edge1,cn=nodes,cn=shared,cn=config';

    private const NODE_LDIF = <<<LDIF
        dn: cn=edge1,cn=nodes,cn=shared,cn=config
        changetype: add
        objectClass: freeDSxNode
        freeDSxNodeRole: read-only
        userPassword: a-node-secret
        LDIF;

    private const WEAKLY_HASHED_LDIF = <<<LDIF
        dn: cn=edge1,cn=nodes,cn=shared,cn=config
        changetype: add
        objectClass: freeDSxNode
        freeDSxNodeRole: read-only
        userPassword: {SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=
        LDIF;

    private const NEW_PASSWORD_LDIF = <<<LDIF
        dn: cn=edge1,cn=nodes,cn=shared,cn=config
        changetype: modify
        replace: userPassword
        userPassword: another-node-secret
        -
        LDIF;

    private string $path;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_node_registration_',
        );
        self::assertIsString($path);
        $this->path = $path;
        $this->start('dc1');
    }

    protected function tearDown(): void
    {
        foreach (['', '-wal', '-shm'] as $suffix) {
            if (file_exists($this->path . $suffix)) {
                unlink($this->path . $suffix);
            }
        }
    }

    public function test_a_node_registered_offline_is_kept_by_the_next_start(): void
    {
        $this->replay(self::NODE_LDIF);

        $this->start('dc1');

        self::assertSame(
            ['read-only'],
            $this->stored(self::NODE_DN)?->get('freeDSxNodeRole')?->getValues(),
        );
    }

    public function test_registering_a_node_offline_and_changing_its_password_each_record_the_change(): void
    {
        $this->replay(self::NODE_LDIF);
        $registered = $this->changedTime();

        $this->replay(self::NEW_PASSWORD_LDIF);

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

        (new LdapServer(new ServerOptions(
            databaseConfig: TestServerOptions::database(PdoConfig::forSqlite($this->path)),
            replicationConfig: TestServerOptions::replicaRole(),
        )))->applyChanges(new StringLdifLoader(self::NODE_LDIF));
    }

    public function test_a_node_registered_offline_with_a_weak_hash_is_refused(): void
    {
        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->replay(self::WEAKLY_HASHED_LDIF);
    }

    public function test_a_provider_given_another_id_is_registered_beside_its_old_one(): void
    {
        $this->start('dc2');

        self::assertSame(
            [true, true],
            [
                $this->stored('cn=dc1,cn=nodes,cn=shared,cn=config') !== null,
                $this->stored('cn=dc2,cn=nodes,cn=shared,cn=config') !== null,
            ],
        );
    }

    private function start(string $id): void
    {
        Container::forServer($this->options($id))
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();
    }

    private function replay(string $ldif): void
    {
        (new LdapServer($this->options('dc1')))->applyChanges(new StringLdifLoader($ldif));
    }

    private function changedTime(): ?string
    {
        return $this->stored(self::NODE_DN)?->get('pwdChangedTime')?->firstValue();
    }

    private function stored(string $dn): ?Entry
    {
        return Container::forServer($this->options('dc1'))
            ->get(ReadEntryInterface::class)
            ->find((new Dn($dn))->normalize());
    }

    private function options(string $id): ServerOptions
    {
        return new ServerOptions(
            databaseConfig: TestServerOptions::database(PdoConfig::forSqlite($this->path)),
            replicationConfig: ReplicationConfig::forProvider(new NodeId($id)),
        );
    }
}
