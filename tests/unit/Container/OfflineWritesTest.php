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

namespace Tests\Unit\FreeDSx\Ldap\Container;

use Closure;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\CarriedServices;
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Container\OfflineWrites;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Import\LdapImporter;
use FreeDSx\Ldap\Server\Backend\Write\Replay\WriteRequestReplayer;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\DirectorySettingsInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettingsReader;
use FreeDSx\Ldap\Server\Initialization\TaskRunner\BlockingStartupTaskRunner;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class OfflineWritesTest extends TestCase
{
    private ServedSettings $served;

    protected function setUp(): void
    {
        $this->served = new ServedSettings(passwords: new PasswordSettings(maxPasswordValues: 2));
    }

    /**
     * @param Closure(OfflineWrites, bool): object $writer
     */
    #[DataProvider('writerProvider')]
    public function test_an_offline_writer_is_built_with_the_served_settings_and_the_carried_instances(
        Closure $writer,
    ): void {
        [$options, $shared, $carried, $configured] = $this->build(
            $writer,
            false,
        );

        self::assertSame(
            [
                $configured,
                [ServedSettings::class => $this->served] + $carried,
            ],
            [$options, $shared],
        );
    }

    /**
     * @param Closure(OfflineWrites, bool): object $writer
     */
    #[DataProvider('writerProvider')]
    public function test_an_offline_writer_ignoring_the_stored_settings_is_built_with_only_the_carried_instances(
        Closure $writer,
    ): void {
        [$options, $shared, $carried, $configured] = $this->build(
            $writer,
            true,
        );

        self::assertSame(
            [$configured, $carried],
            [$options, $shared],
        );
    }

    /**
     * @return iterable<string, array{Closure(OfflineWrites, bool): object}>
     */
    public static function writerProvider(): iterable
    {
        yield 'the importer' => [
            static fn(
                OfflineWrites $offline,
                bool $ignore,
            ): LdapImporter => $offline->importer($ignore),
        ];
        yield 'the replayer' => [
            static fn(
                OfflineWrites $offline,
                bool $ignore,
            ): WriteRequestReplayer => $offline->replayer($ignore),
        ];
    }

    /**
     * Builds the writer, returning the options and instances its container was built from.
     *
     * @param Closure(OfflineWrites, bool): object $writer
     * @return array{ServerOptions, array<class-string, object>, array<class-string, object>, ServerOptions}
     */
    private function build(
        Closure $writer,
        bool $ignoreStoredSettings,
    ): array {
        $configured = TestServerOptions::defaults();
        $carried = [InMemoryStorage::class => Container::forServer($configured)->get(InMemoryStorage::class)];
        $built = [];
        $subject = new OfflineWrites(
            $configured,
            new ServedSettingsReader(
                $this->directorySettings(),
                new BlockingStartupTaskRunner(),
            ),
            new ContainerReloadFactory(static function (
                ServerListenerOptionsInterface $options,
                array $shared,
            ) use (&$built): Container {
                $built[] = [$options, $shared];

                return Container::forServer(
                    $options instanceof ServerOptions ? $options : TestServerOptions::defaults(),
                    $shared,
                );
            }),
            new CarriedServices($carried),
        );

        $writer(
            $subject,
            $ignoreStoredSettings,
        );

        self::assertCount(
            1,
            $built,
        );
        [$options, $shared] = $built[0];
        self::assertInstanceOf(
            ServerOptions::class,
            $options,
        );

        return [
            $options,
            $shared,
            $carried,
            $configured,
        ];
    }

    private function directorySettings(): DirectorySettingsInterface
    {
        $settings = $this->createStub(DirectorySettingsInterface::class);
        $settings
            ->method('ownsAny')
            ->willReturn(true);
        $settings
            ->method('servedOver')
            ->willReturn($this->served);

        return $settings;
    }
}
