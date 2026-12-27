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
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Initialization\DirectoryPreparationInterface;
use FreeDSx\Ldap\ServerOptions;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncMarker;
use FreeDSx\Ldap\Sync\Consumer\Readiness\DataSyncScope;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

/**
 * Keeps the completed data sync in a SQLite database a later start reads.
 */
final class DataSyncMarkerSqliteTest extends TestCase
{
    private ThrowawaySqliteDatabase $database;

    protected function setUp(): void
    {
        $this->database = ThrowawaySqliteDatabase::create();
    }

    protected function tearDown(): void
    {
        $this->database->drop();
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

    public function test_a_start_refused_over_a_stored_setting_has_already_removed_a_completed_scope(): void
    {
        $container = $this->prepared();
        $container
            ->get(DataSyncMarker::class)
            ->write(new DataSyncScope(
                new Dn('dc=foo,dc=bar'),
                '(objectClass=*)',
            ));
        $limits = $container
            ->get(ReadEntryInterface::class)
            ->find(ConfigDn::Limits->dn()->normalize());
        self::assertNotNull($limits);
        $container
            ->get(WriteEntryInterface::class)
            ->store($limits->set(
                'freeDSxLimitSize',
                'not-a-number',
            ));

        try {
            $this->prepared();
            self::fail('The start should have been refused.');
        } catch (InvalidArgumentException) {
            self::assertNull($this->marker()->read());
        }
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
        return new ServerOptions(TestServerOptions::database($this->database->config()));
    }
}
