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
use DateTimeImmutable;
use FreeDSx\Ldap\ProxyServerOptions;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettingsReader;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\BlockingStartupTaskRunner;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\StartupTaskRunnerInterface;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class ServedSettingsReaderTest extends TestCase
{
    private ServedSettings $served;

    private ResolvedSchema $schema;

    protected function setUp(): void
    {
        $this->served = new ServedSettings();
        $this->schema = new ResolvedSchema(
            new Schema(),
            new DateTimeImmutable(),
        );
    }

    public function test_the_settings_and_schema_the_directory_serves_are_given_as_instances(): void
    {
        $subject = new ServedSettingsReader(
            $this->settingsOwning(true),
            new BlockingStartupTaskRunner(),
        );

        self::assertSame(
            [
                ResolvedSchema::class => $this->schema,
                ServedSettings::class => $this->served,
            ],
            $subject->instancesFor(TestServerOptions::defaults()),
        );
    }

    public function test_the_settings_are_read_in_the_runtime_context_of_the_startup_task_runner(): void
    {
        $runner = $this->createMock(StartupTaskRunnerInterface::class);
        $runner
            ->expects(self::once())
            ->method('run')
            ->willReturnCallback(static fn(Closure $task): mixed => $task());
        $subject = new ServedSettingsReader(
            $this->settingsOwning(true),
            $runner,
        );

        self::assertNotSame(
            [],
            $subject->instancesFor(TestServerOptions::defaults()),
        );
    }

    public function test_a_server_whose_directory_owns_no_settings_is_given_none(): void
    {
        $subject = new ServedSettingsReader(
            $this->settingsOwning(false),
            new BlockingStartupTaskRunner(),
        );

        self::assertSame(
            [],
            $subject->instancesFor(TestServerOptions::defaults()),
        );
    }

    public function test_a_proxy_is_given_no_settings(): void
    {
        $subject = new ServedSettingsReader(
            $this->settingsOwning(true),
            new BlockingStartupTaskRunner(),
        );

        self::assertSame(
            [],
            $subject->instancesFor(new ProxyServerOptions()),
        );
    }

    private function settingsOwning(bool $ownsAny): DirectorySettingsInterface
    {
        $settings = $this->createStub(DirectorySettingsInterface::class);
        $settings
            ->method('ownsAny')
            ->willReturn($ownsAny);
        $settings
            ->method('servedOver')
            ->willReturn($this->served);
        $settings
            ->method('servedSchema')
            ->willReturn($this->schema);

        return $settings;
    }
}
