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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\ServerRunner\ProcessTraits;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

final class ProcessTraitsTest extends TestCase
{
    public function test_each_directory_client_holds_its_socket_plus_its_storage_connection(): void
    {
        self::assertEquals(
            new ProcessTraits(
                supportsMultipleWorkers: true,
                descriptorsPerClient: 3,
            ),
            ProcessTraits::ofDirectory(
                PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
                new WorkerLimits(),
            ),
        );
    }

    public function test_a_directory_in_memory_serves_from_one_worker_and_opens_nothing_for_a_client(): void
    {
        self::assertEquals(
            new ProcessTraits(
                supportsMultipleWorkers: false,
                descriptorsPerClient: 1,
            ),
            ProcessTraits::ofDirectory(
                new InMemoryStorageConfig(),
                new WorkerLimits(),
            ),
        );
    }

    #[TestWith([true, 1])]
    #[TestWith([false, 3])]
    public function test_each_directory_client_holds_only_its_socket_when_query_workers_take_every_read(
        bool $takeEveryRead,
        int $expected,
    ): void {
        $traits = ProcessTraits::ofDirectory(
            PdoConfig::forSqlite('/var/lib/ldap.sqlite'),
            new WorkerLimits(
                8,
                4,
                $takeEveryRead,
            ),
        );

        self::assertSame(
            $expected,
            $traits->descriptorsPerClient,
        );
    }
}
