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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration;

use Closure;
use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\RuntimeException as LdapRuntimeException;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Server\Configuration\ConfigReloaderInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\ConfigSections;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\SearchLimitsSection;
use FreeDSx\Ldap\Server\Configuration\ReloadCoordinator;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use Psr\Log\LogLevel;
use RuntimeException;

final class ReloadCoordinatorTest extends TestCase
{
    private ReloadCoordinator $subject;

    private ServerProtocolFactoryInterface $reloadedFactory;

    protected function setUp(): void
    {
        $this->subject = new ReloadCoordinator();
        $this->reloadedFactory = $this->createMock(ServerProtocolFactoryInterface::class);
    }

    public function test_reload_returns_the_new_options_and_a_factory_rebuilt_from_them(): void
    {
        $newOptions = new ServerOptions(
            TestServerOptions::database(TestServerOptions::transientStorage()),
            networkConfig: (new NetworkConfig())->setMaxConnections(123),
        );
        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->expects(self::once())
            ->method('reload')
            ->willReturn($newOptions);

        $rebuiltFrom = null;
        $result = $this->subject->reload(
            (TestServerOptions::defaults())->setConfigReloader($reloader),
            function (ServerListenerOptionsInterface $options) use (&$rebuiltFrom): ServerProtocolFactoryInterface {
                $rebuiltFrom = $options;

                return $this->reloadedFactory;
            },
        );

        self::assertNotNull($result);
        self::assertSame(
            $newOptions,
            $result->options,
        );
        self::assertSame(
            $this->reloadedFactory,
            $result->protocolFactory,
        );
        self::assertSame(
            $newOptions,
            $rebuiltFrom,
        );
    }

    public function test_a_missing_config_reloader_is_a_logged_no_op(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects(self::once())
            ->method('log')
            ->with(
                LogLevel::INFO,
                self::anything(),
                self::callback(static fn(array $context): bool => $context[EventContext::EVENT] === ServerEvent::ReloadIgnored->value
                    && $context[EventContext::REASON] === 'no_reloader'),
            );

        $result = $this->subject->reload(
            (TestServerOptions::defaults())->setLogger($logger),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        );

        self::assertNull($result);
    }

    public function test_a_failing_reload_returns_null_and_logs_an_error(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects(self::once())
            ->method('log')
            ->with(
                LogLevel::ERROR,
                self::anything(),
                self::callback(static fn(array $context): bool => $context[EventContext::EVENT] === ServerEvent::ReloadFailed->value
                    && $context[EventContext::EXCEPTION_CLASS] === RuntimeException::class),
            );

        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->method('reload')
            ->willThrowException(new RuntimeException('Bad configuration.'));

        $result = $this->subject->reload(
            (TestServerOptions::defaults())
                ->setLogger($logger)
                ->setConfigReloader($reloader),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        );

        self::assertNull($result);
    }

    public function test_a_failed_reload_leaves_the_running_password_settings_as_they_were(): void
    {
        $current = TestServerOptions::defaults();
        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->method('reload')
            ->willReturnCallback(static function (ServerOptions $running): ServerOptions {
                (clone $running)->getPasswordConfig()
                    ->setAllowPreHashedPasswords(true);

                throw new RuntimeException('Bad configuration.');
            });

        $result = $this->subject->reload(
            $current->setConfigReloader($reloader),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        );

        self::assertSame(
            [null, false],
            [$result, $current->getPasswordConfig()->isAllowPreHashedPasswords()],
        );
    }

    public function test_a_reload_changing_the_naming_contexts_is_refused_and_logged(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger
            ->expects(self::once())
            ->method('log')
            ->with(
                LogLevel::ERROR,
                self::anything(),
                self::callback(
                    static fn(array $context): bool
                        => $context[EventContext::EVENT] === ServerEvent::ReloadFailed->value
                        && $context[EventContext::EXCEPTION_CLASS] === LdapRuntimeException::class,
                ),
            );

        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->method('reload')
            ->willReturn(new ServerOptions(DatabaseConfig::inMemory(['o=elsewhere'])));

        $result = $this->subject->reload(
            (TestServerOptions::defaults())
                ->setLogger($logger)
                ->setConfigReloader($reloader),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        );

        self::assertNull($result);
    }

    /**
     * @param Closure(ServerOptions): ServerOptions $reload
     */
    #[DataProvider('inPlaceNamingContextChangeProvider')]
    public function test_a_reload_changing_the_running_naming_contexts_in_place_is_refused_and_undone(
        Closure $reload,
    ): void {
        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->method('reload')
            ->willReturnCallback($reload);
        $running = TestServerOptions::defaults()->setConfigReloader($reloader);
        $database = $running->getDatabaseConfig();

        $result = $this->subject->reload(
            $running,
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        );

        self::assertNull($result);
        self::assertSame(
            $database,
            $running->getDatabaseConfig(),
        );
        self::assertSame(
            TestServerOptions::NAMING_CONTEXTS,
            array_map(
                static fn(Dn $suffix): string => $suffix->toString(),
                $database->getNamingContexts(),
            ),
        );
    }

    /**
     * @return iterable<string, array{Closure(ServerOptions): ServerOptions}>
     */
    public static function inPlaceNamingContextChangeProvider(): iterable
    {
        yield 'changing the database config' => [
            static function (ServerOptions $current): ServerOptions {
                $current->getDatabaseConfig()->setNamingContexts(['o=elsewhere']);

                return $current;
            },
        ];
        yield 'replacing the database config' => [
            static fn(ServerOptions $current): ServerOptions => $current->setDatabaseConfig(
                DatabaseConfig::inMemory(['o=elsewhere']),
            ),
        ];
        yield 'changing the running contexts while returning other options' => [
            static function (ServerOptions $current): ServerOptions {
                $current->getDatabaseConfig()->setNamingContexts(['o=elsewhere']);

                return TestServerOptions::defaults();
            },
        ];
    }

    public function test_a_reload_keeping_the_replica_role_with_other_consumer_settings_is_applied(): void
    {
        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->method('reload')
            ->willReturnCallback(static fn(ServerOptions $current): ServerOptions => (clone $current)
                ->setReplicationConfig(ReplicationConfig::forReplica(
                    new NodeId('replica'),
                    new ConsumerConfig((new ClientOptions())->setServers(['provider.example.com'])),
                )));

        self::assertNotNull($this->subject->reload(
            TestServerOptions::defaults()
                ->setReplicationConfig(TestServerOptions::replicaRole())
                ->setConfigReloader($reloader),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        ));
    }

    #[DataProvider('replicationRoleChangeProvider')]
    public function test_a_reload_changing_the_replication_role_is_refused_and_undone(
        ServerOptions $running,
        Closure $reload,
    ): void {
        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->method('reload')
            ->willReturnCallback($reload);
        $replication = $running->setConfigReloader($reloader)->getReplicationConfig();

        $result = $this->subject->reload(
            $running,
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        );

        self::assertNull($result);
        self::assertSame(
            $replication,
            $running->getReplicationConfig(),
        );
    }

    /**
     * @return iterable<string, array{ServerOptions, Closure(ServerOptions): ServerOptions}>
     */
    public static function replicationRoleChangeProvider(): iterable
    {
        yield 'a server becoming a replica' => [
            TestServerOptions::defaults(),
            static fn(ServerOptions $current): ServerOptions => (clone $current)->setReplicationConfig(
                TestServerOptions::replicaRole(),
            ),
        ];
        yield 'a replica dropping its consumer, in place' => [
            TestServerOptions::defaults()->setReplicationConfig(TestServerOptions::replicaRole()),
            static fn(ServerOptions $current): ServerOptions => $current->setReplicationConfig(new ReplicationConfig()),
        ];
    }

    public function test_a_reload_respelling_the_naming_contexts_with_type_aliases_is_applied(): void
    {
        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->method('reload')
            ->willReturn(new ServerOptions(DatabaseConfig::inMemory([
                'domainComponent=example,0.9.2342.19200300.100.1.25=com',
            ])));

        self::assertNotNull($this->subject->reload(
            (new ServerOptions(DatabaseConfig::inMemory(['dc=example,dc=com'])))->setConfigReloader($reloader),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        ));
    }

    public function test_a_reload_keeping_the_naming_contexts_in_another_order_and_spelling_is_applied(): void
    {
        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->method('reload')
            ->willReturn(new ServerOptions(DatabaseConfig::inMemory(array_map(
                strtoupper(...),
                array_reverse(TestServerOptions::NAMING_CONTEXTS),
            ))));

        self::assertNotNull($this->subject->reload(
            (TestServerOptions::defaults())->setConfigReloader($reloader),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        ));
    }

    public function test_options_with_a_config_reloader_can_reload(): void
    {
        self::assertTrue($this->subject->canReload(
            (TestServerOptions::defaults())->setConfigReloader($this->createMock(ConfigReloaderInterface::class)),
        ));
    }

    public function test_options_without_a_config_reloader_cannot_reload(): void
    {
        self::assertFalse($this->subject->canReload(TestServerOptions::defaults()));
    }

    public function test_proxy_options_cannot_reload(): void
    {
        self::assertFalse($this->subject->canReload(new ProxyServerOptions()));
    }

    public function test_options_without_a_config_reloader_can_reload_when_the_directory_owns_settings(): void
    {
        self::assertTrue($this->coordinatorWithStoredMaxSearchSize('4')->canReload(TestServerOptions::defaults()));
    }

    public function test_open_connections_have_a_reload_to_follow_only_with_a_config_reloader(): void
    {
        $coordinator = $this->coordinatorWithStoredMaxSearchSize('4');

        self::assertSame(
            [false, true],
            [
                $coordinator->canFollow(TestServerOptions::defaults()),
                $coordinator->canFollow(
                    TestServerOptions::defaults()->setConfigReloader($this->createStub(ConfigReloaderInterface::class)),
                ),
            ],
        );
    }

    public function test_without_a_config_reloader_a_reload_serves_the_settings_the_directory_owns(): void
    {
        $options = $this->coordinatorWithStoredMaxSearchSize('4')->reload(
            TestServerOptions::defaults(),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        )?->options;

        assert($options instanceof ServerOptions);
        self::assertSame(
            4,
            $options->getSearchLimitsConfig()->getMaxSearchSize(),
        );
    }

    public function test_the_settings_the_directory_owns_take_the_place_of_what_a_reloader_read(): void
    {
        $reloader = $this->createMock(ConfigReloaderInterface::class);
        $reloader
            ->method('reload')
            ->willReturn(TestServerOptions::defaults()->setSearchLimitsConfig(
                new SearchLimitsConfig(maxSearchSize: 9),
            ));

        $options = $this->coordinatorWithStoredMaxSearchSize('4')->reload(
            TestServerOptions::defaults()->setConfigReloader($reloader),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        )?->options;

        assert($options instanceof ServerOptions);
        self::assertSame(
            4,
            $options->getSearchLimitsConfig()->getMaxSearchSize(),
        );
    }

    public function test_a_reload_without_a_config_reloader_leaves_the_running_options_as_they_were(): void
    {
        $running = TestServerOptions::defaults()->setSearchLimitsConfig(new SearchLimitsConfig(maxSearchSize: 9));

        $this->coordinatorWithStoredMaxSearchSize('4')->reload(
            $running,
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        );

        self::assertSame(
            9,
            $running->getSearchLimitsConfig()->getMaxSearchSize(),
        );
    }

    public function test_a_stored_setting_its_section_refuses_fails_the_reload(): void
    {
        $logger = new RecordingLogger();

        $result = $this->coordinatorWithStoredMaxSearchSize('-1')->reload(
            TestServerOptions::defaults()->setLogger($logger),
            fn(ServerListenerOptionsInterface $options) => $this->reloadedFactory,
        );

        self::assertSame(
            [null, [ServerEvent::ReloadFailed->value]],
            [$result, $logger->events()],
        );
    }

    private function coordinatorWithStoredMaxSearchSize(string $maxSearchSize): ReloadCoordinator
    {
        return new ReloadCoordinator(new DirectorySettings(
            EntryFixture::inMemoryStorage(Entry::fromArray(
                ConfigDn::Limits->value,
                [
                    'objectClass' => ['top', 'freeDSxServerConfig', 'freeDSxLimits'],
                    'cn' => ['limits'],
                    'freeDSxLimitSize' => [$maxSearchSize],
                ],
            )),
            new ConfigSections([new SearchLimitsSection()]),
        ));
    }
}
