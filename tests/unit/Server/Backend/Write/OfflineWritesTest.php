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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write;

use Closure;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Container\OpenedStorage;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedOptions;
use FreeDSx\Ldap\Server\Backend\Storage\Import\SeedStream;
use FreeDSx\Ldap\Server\Backend\Write\OfflineWrites;
use FreeDSx\Ldap\Server\Backend\Write\Replay\ReplayOptions;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class OfflineWritesTest extends TestCase
{
    private DirectoryPreparationInterface&MockObject $directory;

    protected function setUp(): void
    {
        $this->directory = $this->createMock(DirectoryPreparationInterface::class);
    }

    /**
     * @param Closure(OfflineWrites): void $write
     */
    #[DataProvider('writeProvider')]
    public function test_a_write_prepares_the_directory_only_for_writing(Closure $write): void
    {
        $this->directory
            ->expects(self::once())
            ->method('prepareToWrite');
        foreach (['prepareToRead', 'prepareToServe', 'prepareToReload'] as $never) {
            $this->directory
                ->expects(self::never())
                ->method($never);
        }

        $write($this->offlineWrites(TestServerOptions::defaults()));
    }

    public function test_a_read_only_replica_refuses_an_import_before_preparing_its_directory(): void
    {
        $this->directory
            ->expects(self::never())
            ->method('prepareToWrite');
        $subject = $this->offlineWrites(
            TestServerOptions::defaults()->setReplicationConfig(TestServerOptions::replicaRole()),
        );

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('A read-only replica cannot be written locally; write to the provider instead.');

        $subject->import(
            new SeedStream([]),
            new SeedOptions(),
        );
    }

    /**
     * @return iterable<string, array{Closure(OfflineWrites): void}>
     */
    public static function writeProvider(): iterable
    {
        foreach (['under the stored settings' => false, 'ignoring the stored settings' => true] as $name => $ignore) {
            yield "an import {$name}" => [
                static fn(OfflineWrites $offline) => $offline->import(
                    new SeedStream([]),
                    new SeedOptions(ignoreStoredSettings: $ignore),
                ),
            ];
            yield "a replay {$name}" => [
                static fn(OfflineWrites $offline) => $offline->replay(
                    [],
                    new ReplayOptions(ignoreStoredSettings: $ignore),
                ),
            ];
        }
    }

    private function offlineWrites(ServerOptions $options): OfflineWrites
    {
        return new OfflineWrites(
            $options,
            new ContainerReloadFactory(static fn(
                ServerListenerOptionsInterface $rebuilt,
                array $shared,
            ): Container => Container::forServer(
                $options,
                $shared,
            )),
            new OpenedStorage([DirectoryPreparationInterface::class => $this->directory]),
        );
    }
}
