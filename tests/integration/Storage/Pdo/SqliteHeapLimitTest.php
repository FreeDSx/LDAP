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

namespace Tests\Integration\FreeDSx\Ldap\Storage\Pdo;

use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Container\ContainerReloadFactory;
use FreeDSx\Ldap\Container\Contributor\ListenerContributorInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\SqliteHeap;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Initialization\ServerInitialization;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\ServerOptions;
use PDO;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

use function file_exists;
use function sys_get_temp_dir;
use function tempnam;
use function unlink;

/**
 * SQLite only lets a process lower its heap limit; each test needs a process of its own.
 */
final class SqliteHeapLimitTest extends TestCase
{
    use RequiresExtensionsTrait;

    private string $path;

    protected function setUp(): void
    {
        $path = tempnam(
            sys_get_temp_dir(),
            'sqlite-heap-',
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

    #[RunInSeparateProcess]
    public function test_a_lower_limit_already_in_place_is_kept(): void
    {
        $config = PdoConfig::forSqlite(':memory:');
        $config->setSessionStatements([
            ...$config->getSessionStatements(),
            'PRAGMA hard_heap_limit = 50000000',
        ])->setSqliteHeapLimit(100_000_000);

        $heap = Container::forServer(TestServerOptions::forStorage($config))
            ->get(PdoConnection::class)
            ->usingPdo(SqliteHeap::of(...));

        self::assertSame(
            50_000_000,
            $heap->limit,
        );
    }

    #[RunInSeparateProcess]
    public function test_a_limit_above_the_page_cache_but_below_what_one_connection_needs_warns_at_startup(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $logger = new RecordingLogger();

        Container::forServer(
            (new ServerOptions(TestServerOptions::database(
                PdoConfig::forSqlite($this->path)->setSqliteHeapLimit(3_000_000),
            )))->setLogger($logger),
        )->get(ServerInitialization::class)->start();

        $reasons = [];
        foreach ($logger->records as $record) {
            if (($record['context'][EventContext::EVENT] ?? null) === ServerEvent::ConcurrencyLimited->value) {
                $reasons[] = $record['context'][EventContext::REASON] ?? null;
            }
        }
        self::assertContains(
            ConcurrencyLimitReason::SqliteHeapLimit->value,
            $reasons,
        );
    }

    #[RunInSeparateProcess]
    public function test_a_reload_leaves_the_heap_limit_the_server_started_with(): void
    {
        $this->requirePcntl();
        $this->requirePosix();
        $container = Container::forServer(new ServerOptions(TestServerOptions::database(
            PdoConfig::forSqlite($this->path)->setSqliteHeapLimit(100_000_000),
        )));
        $container->get(ServerInitialization::class)->start();

        $container->get(ContainerReloadFactory::class)->rebuild(
            new ServerOptions(TestServerOptions::database(
                PdoConfig::forSqlite($this->path)->setSqliteHeapLimit(30_000_000),
            )),
            $container->get(ListenerContributorInterface::class)->reloadInstances(),
        )->get(ServerInitialization::class)->reload();

        self::assertSame(
            100_000_000,
            SqliteHeap::of(new PDO('sqlite::memory:'))->limit,
        );
    }
}
