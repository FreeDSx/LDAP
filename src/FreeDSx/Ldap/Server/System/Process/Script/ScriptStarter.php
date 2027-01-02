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

namespace FreeDSx\Ldap\Server\System\Process\Script;

use FreeDSx\Ldap\Server\System\Php\PhpIni;
use FreeDSx\Ldap\Server\System\Php\PhpRuntime;
use FreeDSx\Socket\Io\IoInterface;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\SocketOptions;

use function class_exists;
use function proc_open;
use function restore_error_handler;
use function set_error_handler;

/**
 * Starts PHP scripts as processes of their own, each with a socket to talk to it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ScriptStarter
{
    private const READ_SIZE = 65_536;

    /**
     * @param IoInterface $io How a wait for a script is done.
     */
    public function __construct(
        private IoInterface $io,
        private PhpRuntime $php = new PhpRuntime(),
        private PhpIni $ini = new PhpIni(),
    ) {
        // Autoloading fails once a process is out of file descriptors.
        class_exists(ScriptNotStartedException::class);
    }

    /**
     * @param array<string, string> $settings The PHP settings of the script (its memory limit is that of this process).
     * @param list<string> $arguments
     * @param bool $isSilent Whether its output is dropped rather than added to that of this process.
     * @throws ScriptNotStartedException when the system refuses another process.
     */
    public function start(
        string $script,
        array $settings = [],
        array $arguments = [],
        bool $isSilent = true,
    ): ScriptProcess {
        $command = $this->command(
            $script,
            $settings,
        );
        [$process, $connection] = $this->open(
            [...$command, ...$arguments],
            $isSilent,
        );

        return new ScriptProcess(
            $process,
            $connection,
            new Socket(
                $connection,
                // What a script does can take any time.
                (new SocketOptions())
                    ->setIo($this->io)
                    ->setBufferSize(self::READ_SIZE)
                    ->setTimeoutRead(0),
            ),
        );
    }

    /**
     * @param non-empty-list<string> $command
     * @return array{resource, resource} The process and the connection to it.
     * @throws ScriptNotStartedException
     */
    private function open(
        array $command,
        bool $isSilent,
    ): array {
        $error = 'unknown error';
        // An error handler of the application could otherwise hide the reason of a failure.
        set_error_handler(static function (
            int $level,
            string $message,
        ) use (&$error): bool {
            $error = $message;

            return true;
        });

        try {
            $process = proc_open(
                $command,
                $isSilent
                    ? [['socket'], ['null']]
                    : [['socket']],
                $pipes,
                options: ['bypass_shell' => true],
            );
        } finally {
            restore_error_handler();
        }

        if ($process === false) {
            throw new ScriptNotStartedException($error);
        }

        return [$process, $pipes[0]];
    }

    /**
     * @param array<string, string> $settings
     * @return non-empty-list<string>
     */
    private function command(
        string $script,
        array $settings,
    ): array {
        $settings += ['memory_limit' => $this->ini->get('memory_limit')];
        $command = [$this->php->binary()];
        $configuration = $this->ini->file();
        if ($configuration !== null) {
            $command[] = '-c';
            $command[] = $configuration;
        }
        foreach ($settings as $name => $value) {
            $command[] = '-d';
            $command[] = $name . '=' . $value;
        }
        $command[] = $script;

        return $command;
    }
}
