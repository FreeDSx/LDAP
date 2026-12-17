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

namespace Tests\Integration\FreeDSx\Ldap\Sync\Consumer\Readiness;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * Keeps the completed data sync in a SQLite database a later start reads.
 */
final class DataSyncMarkerSqliteTest extends TestCase
{
    private string $path;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'freedsx_data_sync_',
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

    #[DataProvider('baseProvider')]
    public function test_a_completed_scope_is_read_back_by_a_later_start(string $base): void
    {
        $scope = new DataSyncScope(
            new Dn($base),
            '(objectClass=*)',
        );
        $this->prepared()
            ->get(DataSyncMarker::class)
            ->write($scope);

        self::assertTrue($this->marker()->read()?->equals($scope));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function baseProvider(): array
    {
        return [
            'a naming context' => ['dc=foo,dc=bar'],
            'the root' => [''],
        ];
    }

    public function test_a_start_as_anything_but_a_replica_removes_a_completed_scope(): void
    {
        $this->prepared()
            ->get(DataSyncMarker::class)
            ->write(new DataSyncScope(
                new Dn('dc=foo,dc=bar'),
                '(objectClass=*)',
            ));

        $this->prepared();

        self::assertNull($this->marker()->read());
    }

    private function prepared(): Container
    {
        $container = Container::forServer($this->options());
        $container
            ->get(DirectoryPreparationInterface::class)
            ->prepareToServe();

        return $container;
    }

    private function marker(): DataSyncMarker
    {
        return Container::forServer($this->options())->get(DataSyncMarker::class);
    }

    private function options(): ServerOptions
    {
        return new ServerOptions(TestServerOptions::database(PdoConfig::forSqlite($this->path)));
    }
}
