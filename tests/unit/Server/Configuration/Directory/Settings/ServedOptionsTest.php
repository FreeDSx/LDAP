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

namespace Tests\Unit\FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use Closure;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedOptions;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\BlockingStartupTaskRunner;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ServedOptionsTest extends TestCase
{
    public function test_the_served_options_hold_the_stored_settings_and_leave_the_configured_options_untouched(): void
    {
        $configured = TestServerOptions::defaults();
        $served = (new ServedOptions(
            $this->settingsOwning(true),
            new BlockingStartupTaskRunner(),
        ))->of($configured);

        self::assertInstanceOf(
            ServerOptions::class,
            $served,
        );
        self::assertNotSame(
            $configured,
            $served,
        );
        self::assertSame(
            [3, 1],
            [
                $served->getPasswordConfig()->getMaxPasswordValues(),
                $configured->getPasswordConfig()->getMaxPasswordValues(),
            ],
        );
    }

    public function test_the_stored_settings_are_read_in_the_runtime_context_of_the_startup_task_runner(): void
    {
        $runner = $this->createMock(StartupTaskRunnerInterface::class);
        $runner
            ->expects(self::once())
            ->method('run')
            ->willReturnCallback(static fn(Closure $task) => $task());

        $served = (new ServedOptions(
            $this->settingsOwning(true),
            $runner,
        ))->of(TestServerOptions::defaults());

        self::assertInstanceOf(
            ServerOptions::class,
            $served,
        );
        self::assertSame(
            3,
            $served->getPasswordConfig()->getMaxPasswordValues(),
        );
    }

    public function test_a_server_whose_directory_owns_no_settings_serves_the_configured_options(): void
    {
        $configured = TestServerOptions::defaults();

        self::assertSame(
            $configured,
            (new ServedOptions(
                $this->settingsOwning(false),
                new BlockingStartupTaskRunner(),
            ))->of($configured),
        );
    }

    private function settingsOwning(bool $ownsAny): DirectorySettingsInterface
    {
        $settings = $this->createStub(DirectorySettingsInterface::class);
        $settings
            ->method('ownsAny')
            ->willReturn($ownsAny);
        $settings
            ->method('applyTo')
            ->willReturnCallback(static fn(ServerOptions $options) => $options
                ->getPasswordConfig()
                ->setMaxPasswordValues(3));

        return $settings;
    }
}
