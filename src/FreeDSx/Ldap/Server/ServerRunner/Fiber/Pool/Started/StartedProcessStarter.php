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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started;

use FreeDSx\Ldap\Exception\ProcessNotStartedException;
use FreeDSx\Ldap\Resources;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\ProcessStarterInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\RunningProcessInterface;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptProcess;
use FreeDSx\Ldap\Server\System\Process\Script\ScriptStarter;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\SocketServer;

/**
 * Starts the processes of a pool as scripts, for Windows where PHP cannot fork.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class StartedProcessStarter implements ProcessStarterInterface
{
    private const SCRIPT = 'scripts/server-worker.php';

    /**
     * @param int $workers How many processes of the pool serve clients.
     * @param string $options The options of the server as they were before its setup file ran.
     * @param list<string> $autoloadFiles
     */
    public function __construct(
        private ScriptStarter $scripts,
        private StartedPoolFiles $files,
        private int $workers,
        private string $options,
        private array $autoloadFiles,
        private ClockInterface $clock,
    ) {}

    public function start(
        int $id,
        SocketServer $listener,
        bool $replacesLost,
    ): RunningProcessInterface {
        $process = $this->scripts->start(
            Resources::path(self::SCRIPT),
            arguments: $this->autoloadFiles,
            isSilent: false,
        );

        try {
            return $this->handOver(
                $process,
                $id,
                $listener,
                $replacesLost,
            );
        } catch (ConnectionException $e) {
            $process->kill();
            $process->awaitEnd();

            throw new ProcessNotStartedException(
                $e->getMessage(),
                previous: $e,
            );
        }
    }

    /**
     * Sends the process its task (other users of the system could read a command line).
     *
     * @throws ConnectionException
     */
    private function handOver(
        ScriptProcess $process,
        int $id,
        SocketServer $listener,
        bool $replacesLost,
    ): StartedProcess {
        $connection = ControlConnection::create();
        $sharedListener = $listener->shareWith($process->id());
        $sharedConnection = $connection->shareWith($process->id());

        $task = new WorkerTask(
            $id,
            $this->workers,
            $replacesLost,
            $this->options,
            $this->files->share(),
            $sharedListener->id(),
            $sharedConnection->id(),
        );
        $process->socket()->write($task->toBytes());
        // The process reads its task to the end.
        $process->socket()->close();

        return new StartedProcess(
            $process,
            $connection,
            [$sharedListener, $sharedConnection],
            $this->clock,
        );
    }
}
