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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool;

use FreeDSx\Ldap\Resources;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\ConnectionSettings;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\DriverErrorInfo;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\MysqlError;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\SqliteError;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Client\WorkerConnection;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\Operation;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message\QueryException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptNotStartedException;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptStarter;

use function class_exists;
use function sprintf;

/**
 * Starts the processes that run database statements.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WorkerStarter
{
    private const SCRIPT = 'scripts/query-worker.php';

    private const SETTINGS = [
        // A worker waits without a limit for its next statement, also inside of a transaction.
        'default_socket_timeout' => '-1',
        // The server only sees that a worker ended, and not why.
        'log_errors' => '1',
        'opcache.enable_cli' => '0',
        'zend.exception_ignore_args' => '1',
    ];

    /**
     * @param int|null $memoryLimit The bytes each process may use, or null for the limit of this one.
     * @param int $blockingWait The microseconds every client waits for an answer before the others go on without it.
     */
    public function __construct(
        private ConnectionSettings $settings,
        private ScriptStarter $scripts,
        private ?int $memoryLimit = null,
        private int $blockingWait = 0,
    ) {
        // Reporting a process that cannot start must not have to load a class once no descriptor is free.
        class_exists(DriverErrorInfo::class);
        class_exists(MysqlError::class);
        class_exists(SqliteError::class);
        class_exists(QueryException::class);
        class_exists(StorageIoException::class);
    }

    /**
     * @throws QueryException when the system refuses another process.
     */
    public function start(): Worker
    {
        try {
            $process = $this->scripts->start(
                Resources::path(self::SCRIPT),
                $this->phpSettings(),
            );
        } catch (ScriptNotStartedException $e) {
            throw new QueryException(
                sprintf(
                    'Could not start a process to run the database queries: %s',
                    $e->getMessage(),
                ),
                [QueryException::NOT_CONNECTED],
                $e,
            );
        }
        $connection = new WorkerConnection(
            $process->socket(),
            $process->blockingWait($this->blockingWait),
        );
        // Sent since other users of the system could read a command line.
        $connection->tell(
            Operation::Configure,
            $this->settings->toArray(),
        );

        return new Worker(
            $process,
            $connection,
        );
    }

    /**
     * @return array<string, string>
     */
    private function phpSettings(): array
    {
        return $this->memoryLimit === null
            ? self::SETTINGS
            : [
                ...self::SETTINGS,
                'memory_limit' => (string) $this->memoryLimit,
            ];
    }
}
