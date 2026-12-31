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

namespace Tests\Unit\FreeDSx\Ldap\Server\ServerRunner;

use FreeDSx\Ldap\Container\OpenedSession;
use FreeDSx\Ldap\Server\Configuration\ConfigReloaderInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;
use FreeDSx\Ldap\Server\Configuration\ReloadCoordinator;
use FreeDSx\Ldap\Server\ServerProtocolFactoryInterface;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class RunnerConfigurationTest extends TestCase
{
    private ConfigReloaderInterface&MockObject $reloader;

    private ServerOptions $startupOptions;

    private ServerOptions $reloadedOptions;

    private ServerProtocolFactoryInterface $startupFactory;

    private ServerProtocolFactoryInterface $reloadedFactory;

    /**
     * What the directory stores of the followed configuration, which a rebuild may find changed.
     */
    private int $revision = 0;

    private bool $isStoredSchema = true;

    private RunnerConfiguration $subject;

    protected function setUp(): void
    {
        $this->reloader = $this->createMock(ConfigReloaderInterface::class);
        $this->startupOptions = TestServerOptions::defaults()->setConfigReloader($this->reloader);
        $this->reloadedOptions = TestServerOptions::defaults();
        $this->startupFactory = $this->createMock(ServerProtocolFactoryInterface::class);
        $this->reloadedFactory = $this->createMock(ServerProtocolFactoryInterface::class);

        $this->subject = $this->makeSubject($this->startupOptions);
    }

    public function test_a_reload_replaces_what_new_connections_are_served_under(): void
    {
        $this->reloader
            ->method('reload')
            ->willReturn($this->reloadedOptions);

        self::assertTrue($this->subject->reload([]));
        self::assertSame(
            [$this->reloadedOptions, $this->reloadedFactory],
            [$this->subject->options(), $this->subject->protocolFactory()],
        );
    }

    public function test_a_failed_reload_keeps_the_configuration(): void
    {
        $this->reloader
            ->method('reload')
            ->willThrowException(new RuntimeException('invalid'));

        self::assertFalse($this->subject->reload([]));
        self::assertSame(
            [$this->startupOptions, $this->startupFactory],
            [$this->subject->options(), $this->subject->protocolFactory()],
        );
    }

    public function test_a_failed_reload_still_serves_a_changed_schema_with_the_options_already_running(): void
    {
        $this->isStoredSchema = false;
        $this->reloader
            ->method('reload')
            ->willThrowException(new RuntimeException('invalid'));

        self::assertFalse($this->subject->reload([]));
        self::assertSame(
            [$this->startupOptions, $this->reloadedFactory],
            [$this->subject->options(), $this->subject->protocolFactory()],
        );
    }

    public function test_a_failed_reload_still_has_every_connection_follow_what_the_directory_stores(): void
    {
        $this->reloader
            ->method('reload')
            ->willThrowException(new RuntimeException('invalid'));

        $this->subject->reload([]);

        self::assertSame(
            [1, true],
            [$this->revision, $this->subject->isFollowed()],
        );
    }

    public function test_a_failed_reload_holds_back_the_ones_clients_cause_until_another_succeeds(): void
    {
        $this->reloader
            ->method('reload')
            ->willReturnOnConsecutiveCalls(
                self::throwException(new RuntimeException('invalid')),
                $this->reloadedOptions,
            );
        $beforeAny = $this->subject->canReloadForClient();

        $this->subject->reload([]);
        $afterFailure = $this->subject->canReloadForClient();
        $this->subject->reload([]);

        self::assertSame(
            [true, false, true],
            [
                $beforeAny,
                $afterFailure,
                $this->subject->canReloadForClient(),
            ],
        );
    }

    public function test_a_failed_reload_of_a_server_with_nothing_followed_leaves_other_processes_alone(): void
    {
        $this->reloader
            ->method('reload')
            ->willThrowException(new RuntimeException('invalid'));
        $subject = new RunnerConfiguration(
            $this->startupOptions,
            $this->startupFactory,
            fn(): ServerProtocolFactoryInterface => $this->reloadedFactory,
        );

        $subject->reload([]);

        self::assertFalse($subject->isFollowed());
    }

    public function test_the_connections_of_other_processes_follow_what_a_config_reloader_loaded(): void
    {
        $this->reloader
            ->method('reload')
            ->willReturn($this->reloadedOptions->setConfigReloader($this->reloader));

        $this->subject->reload([]);

        self::assertTrue($this->subject->isFollowed());
    }

    #[DataProvider('storedChangeProvider')]
    public function test_the_connections_of_other_processes_follow_the_directory_only_when_their_part_changed(
        int $revision,
        bool $isFollowed,
    ): void {
        $subject = $this->makeSubject(
            TestServerOptions::defaults(),
            new ReloadCoordinator($this->directorySettings()),
            $revision,
        );

        self::assertSame(
            [true, $isFollowed],
            [$subject->reload([]), $subject->isFollowed()],
        );
    }

    /**
     * @return array<string, array{int, bool}>
     */
    public static function storedChangeProvider(): array
    {
        return [
            'nothing they follow changed' => [
                0,
                false,
            ],
            'what they follow changed' => [
                1,
                true,
            ],
        ];
    }

    public function test_following_a_reload_hands_it_to_open_connections_without_rebuilding_for_new_ones(): void
    {
        $this->reloader
            ->method('reload')
            ->willReturn($this->reloadedOptions);

        self::assertTrue($this->subject->follow([]));
        self::assertSame(
            [1, $this->startupFactory],
            [$this->revision, $this->subject->protocolFactory()],
        );
    }

    public function test_a_reload_that_fails_is_not_followed(): void
    {
        $this->reloader
            ->method('reload')
            ->willThrowException(new RuntimeException('invalid'));

        self::assertFalse($this->subject->follow([]));
        self::assertSame(
            0,
            $this->revision,
        );
    }

    public function test_without_a_config_reloader_open_connections_follow_the_directory(): void
    {
        self::assertTrue($this->makeSubject(TestServerOptions::defaults())->follow([]));
        self::assertSame(
            1,
            $this->revision,
        );
    }

    public function test_a_session_that_continues_follows_what_changed_while_the_configuration_was_read(): void
    {
        $this->subject->resume(new OpenedSession());

        self::assertSame(
            1,
            $this->revision,
        );
    }

    private function directorySettings(): DirectorySettingsInterface
    {
        $settings = $this->createStub(DirectorySettingsInterface::class);
        $settings
            ->method('ownsAny')
            ->willReturn(true);

        return $settings;
    }

    private function makeSubject(
        ServerOptions $options,
        ReloadCoordinator $coordinator = new ReloadCoordinator(),
        int $revisionOnceRebuilt = 0,
    ): RunnerConfiguration {
        $followed = $this->createStub(FollowedConfigurationInterface::class);
        $followed
            ->method('revision')
            ->willReturnCallback(fn(): int => $this->revision);
        $followed
            ->method('reread')
            ->willReturnCallback(function (): void {
                $this->revision++;
            });
        $followed
            ->method('isStoredSchema')
            ->willReturnCallback(fn(): bool => $this->isStoredSchema);

        return new RunnerConfiguration(
            $options,
            $this->startupFactory,
            function () use ($revisionOnceRebuilt): ServerProtocolFactoryInterface {
                $this->revision = $revisionOnceRebuilt;

                return $this->reloadedFactory;
            },
            $followed,
            $coordinator,
        );
    }
}
