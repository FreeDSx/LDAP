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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker;

use Closure;
use FreeDSx\EventLoop\EventLoop;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Client\WorkerPdo;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerLimits;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerPool;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool\WorkerStarter;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptStarter;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use PDO;

/**
 * Makes connections whose statements run in other processes, and only hold up the client that waits for them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WorkerPdoFactory
{
    /**
     * A write is many statements that each take SQLite far less than this many microseconds, and others wait for it.
     */
    private const SQLITE_WRITE_WAIT = 500;

    public function __construct(
        private EventLoop $loop,
        private EventLoopTaskSpawner $tasks,
        private ClockInterface $clock,
        private RunnerConfig $runner,
        private ScriptStarter $scripts,
    ) {}

    /**
     * @return Closure(): PDO
     */
    public function opener(
        PdoConfig $config,
        WorkerLimits $limits,
    ): Closure {
        $settings = ConnectionSettings::of($config);
        $memoryLimit = $limits->memoryOfEach($this->runner->getMemoryLimit());

        // Reads have workers of their own since writes can hold theirs while waiting for a lock.
        $readers = $this->makePool(
            new WorkerStarter(
                $settings,
                $this->scripts,
                $memoryLimit,
            ),
            $limits->readers(),
        );
        $writers = $this->makePool(
            new WorkerStarter(
                $settings,
                $this->scripts,
                $memoryLimit,
                $config->getDriver() === PdoDriver::Sqlite
                    ? self::SQLITE_WRITE_WAIT
                    : 0,
            ),
            $limits->writers(),
        );
        $errors = new PdoErrorFactory($config->getDriver());

        return static fn(): PDO => new WorkerPdo(
            $readers,
            $writers,
            $errors,
        );
    }

    private function makePool(
        WorkerStarter $starter,
        int $maxWorkers,
    ): WorkerPool {
        $pool = new WorkerPool(
            $starter,
            $this->loop,
            $this->clock,
            $maxWorkers,
        );
        // A worker holds the port open for as long as it runs.
        $this->tasks->onLoopEnd($pool->stop(...));

        return $pool;
    }
}
