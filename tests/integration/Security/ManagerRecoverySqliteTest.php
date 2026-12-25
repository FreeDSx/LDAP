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

namespace Tests\Integration\FreeDSx\Ldap\Security;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RecordRefusedException;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\LdapServer;
use FreeDSx\Ldap\Ldif\Loader\StringLdifLoader;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Server\Backend\Auth\Authenticator\ConfigIdentityAuthenticator;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\ManagerElevation;
use FreeDSx\Ldap\Server\Backend\Auth\Elevation\NodeElevation;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeBindMechanismRecorder;
use FreeDSx\Ldap\Server\Configuration\Directory\Node\NodeIdentities;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\PasswordPolicy\Decision\OperationalChanges;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\ReplicaPasswordStateStoreInterface;
use FreeDSx\Ldap\Server\PasswordPolicy\UserPasswordState;
use FreeDSx\Ldap\Server\Token\ManagerToken;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Socket\Socket;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\NodeFixture;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * Recovers a lost manager password by replaying a change offline, the way an operator with the database would.
 */
final class ManagerRecoverySqliteTest extends TestCase
{
    private const LOST_PASSWORD_HASH = '{SHA}jLIjfQZ5yojbZGTqxg2pY0VROWQ=';

    private const RECOVERED_PASSWORD = 'a-recovered-secret';

    private const RECOVERY_LDIF = <<<LDIF
        dn: cn=manager,cn=config
        changetype: modify
        replace: userPassword
        userPassword: a-recovered-secret
        -
        LDIF;

    private const LOCKOUT_LDIF = <<<LDIF
        dn: cn=manager,cn=config
        changetype: modify
        replace: pwdAccountLockedTime
        pwdAccountLockedTime: 20261210000000Z
        -
        replace: pwdFailureTime
        pwdFailureTime: 20261210000000Z
        -
        LDIF;

    private const ASSIGN_POLICY_LDIF = <<<LDIF
        dn: cn=manager,cn=config
        changetype: modify
        replace: freeDSxPasswordPolicy
        freeDSxPasswordPolicy: cn=config
        -
        LDIF;

    private const CONTENT_LDIF = <<<LDIF
        dn: dc=foo,dc=bar
        changetype: add
        objectClass: domain
        dc: foo
        LDIF;

    private string $path;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_manager_recovery_',
        );
        self::assertIsString($path);
        $this->path = $path;
    }

    protected function tearDown(): void
    {
        foreach (['', '-wal', '-shm'] as $suffix) {
            if (file_exists($this->path . $suffix)) {
                unlink($this->path . $suffix);
            }
        }
    }

    #[DataProvider('serverProvider')]
    public function test_an_offline_replay_gives_the_manager_a_password_it_then_binds_with(bool $replica): void
    {
        $this->serveOnce($replica);

        (new LdapServer($this->options($replica)))->applyChanges(new StringLdifLoader(self::RECOVERY_LDIF));
        $container = Container::forServer($this->options($replica));

        self::assertInstanceOf(
            ManagerToken::class,
            (new ConfigIdentityAuthenticator(
                $container
                    ->forConnection(
                        $this->createMock(Socket::class),
                        new ConnectionContext(),
                    )
                    ->get(PasswordAuthenticatableInterface::class),
                null,
                new ManagerElevation(),
                new NodeElevation(
                    $container->get(NodeIdentities::class),
                    $container->get(AttributeTypeSpelling::class),
                    NodeFixture::admission(),
                    $container->get(NodeBindMechanismRecorder::class),
                ),
            ))->authenticate(
                ConfigDn::Manager->value,
                self::RECOVERED_PASSWORD,
            ),
        );
    }

    #[DataProvider('serverProvider')]
    public function test_an_offline_replay_of_a_new_password_lifts_the_managers_lockout(bool $replica): void
    {
        $this->serveOnce($replica);
        (new LdapServer($this->options($replica)))->applyChanges(new StringLdifLoader(self::LOCKOUT_LDIF));

        (new LdapServer($this->options($replica)))->applyChanges(new StringLdifLoader(self::RECOVERY_LDIF));
        $manager = Container::forServer($this->options($replica))
            ->get(ReadBackendInterface::class)
            ->get(ConfigDn::Manager->dn());

        self::assertNotNull($manager);
        self::assertFalse($manager->has('pwdAccountLockedTime'));
        self::assertFalse($manager->has('pwdFailureTime'));
        self::assertTrue($manager->has('pwdChangedTime'));
    }

    public function test_a_replicas_offline_replay_of_a_new_password_voids_the_lock_it_holds_for_its_manager(): void
    {
        $this->serveOnce(true);
        $before = $this->storedManager();
        $uuid = $before->getUuid();
        self::assertNotNull($uuid);
        $versionBefore = UserPasswordState::fromEntry($before)->expiration->changedAt;
        $store = Container::forServer($this->options(true))->get(ReplicaPasswordStateStoreInterface::class);
        $store->atomicMutate(
            $uuid,
            $versionBefore,
            static fn(): OperationalChanges => OperationalChanges::of(Change::replace(
                'pwdAccountLockedTime',
                '20261210000000Z',
            )),
        );

        (new LdapServer($this->options(true)))->applyChanges(new StringLdifLoader(self::RECOVERY_LDIF));
        $versionAfter = UserPasswordState::fromEntry($this->storedManager())->expiration->changedAt;

        self::assertNotEquals(
            $versionBefore,
            $versionAfter,
        );
        self::assertSame(
            [true, false],
            [
                $store->load($uuid)->isRecordedAgainst($versionBefore),
                $store->load($uuid)->isRecordedAgainst($versionAfter),
            ],
        );
    }

    /**
     * @return iterable<string, array{bool}>
     */
    public static function serverProvider(): iterable
    {
        yield 'a primary' => [false];
        yield 'a read-only replica' => [true];
    }

    public function test_an_offline_replay_assigning_the_manager_a_policy_is_refused(): void
    {
        $this->serveOnce(false);

        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        (new LdapServer($this->options(false)))->applyChanges(new StringLdifLoader(self::ASSIGN_POLICY_LDIF));
    }

    public function test_a_replicas_offline_replay_refuses_a_change_outside_its_configuration(): void
    {
        $this->serveOnce(true);

        $this->expectException(RecordRefusedException::class);
        $this->expectExceptionCode(ResultCode::UNWILLING_TO_PERFORM);

        (new LdapServer($this->options(true)))->applyChanges(new StringLdifLoader(self::CONTENT_LDIF));
    }

    private function storedManager(): Entry
    {
        return Container::forServer($this->options(true))
            ->get(ReadBackendInterface::class)
            ->get(ConfigDn::Manager->dn())
            ?? throw new RuntimeException('The manager entry is not stored.');
    }

    private function serveOnce(bool $replica): void
    {
        Container::forServer($this->options($replica))
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();
    }

    private function options(bool $replica): ServerOptions
    {
        $storage = PdoConfig::forSqlite($this->path);
        $options = $replica
            ? TestServerOptions::replicaOn($storage)
            : new ServerOptions(TestServerOptions::database($storage));

        $options->getInitialSettings()->setManagerPassword(self::LOST_PASSWORD_HASH);

        return $options;
    }
}
