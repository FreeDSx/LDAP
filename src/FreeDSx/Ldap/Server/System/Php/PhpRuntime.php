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

namespace FreeDSx\Ldap\Server\System\Php;

use Composer\Autoload\ClassLoader;

use function array_filter;
use function array_keys;
use function array_unshift;
use function array_values;
use function basename;
use function class_exists;
use function defined;
use function function_exists;
use function is_file;
use function is_string;

use const PHP_BINARY;
use const PHP_OS_FAMILY;
use const PHP_VERSION_ID;

/**
 * What the running PHP provides.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PhpRuntime
{
    private const PROCESS_FUNCTIONS = [
        'proc_open',
        'proc_close',
        'proc_get_status',
        'proc_terminate',
    ];

    /**
     * Whether this process can fork others and end them.
     */
    public function supportsForking(): bool
    {
        return function_exists('pcntl_fork')
            && function_exists('posix_kill');
    }

    /**
     * Whether this process can handle or ignore signals.
     */
    public function supportsSignals(): bool
    {
        // Some systems disable this function while the extension is there.
        return function_exists('pcntl_signal');
    }

    /**
     * The functions to start and end other programs that the configuration disables.
     *
     * @return list<string>
     */
    public function missingProcessFunctions(): array
    {
        return array_values(array_filter(
            self::PROCESS_FUNCTIONS,
            static fn(string $function): bool => !function_exists($function),
        ));
    }

    /**
     * Whether this process can have a name of its own.
     */
    public function supportsProcessTitles(): bool
    {
        // On Windows a title only renames the console window that every process of the server shares.
        return !$this->isWindows()
            && function_exists('cli_set_process_title')
            && function_exists('cli_get_process_title');
    }

    /**
     * Whether the configuration lets this process change its settings.
     */
    public function supportsIniChanges(): bool
    {
        return function_exists('ini_set');
    }

    public function isWindows(): bool
    {
        return PHP_OS_FAMILY === 'Windows';
    }

    /**
     * Whether PHP can receive the events of a Windows console, such as Ctrl+C.
     */
    public function receivesConsoleEvents(): bool
    {
        return defined('PHP_WINDOWS_EVENT_CTRL_C');
    }

    /**
     * Whether PDO has a class for each driver, with the constants and methods special to it.
     */
    public function hasPdoDriverClasses(): bool
    {
        return PHP_VERSION_ID >= 80400;
    }

    /**
     * The path of the PHP executable.
     */
    public function binary(): string
    {
        return PHP_BINARY;
    }

    /**
     * The autoload files of Composer in use, in the order to load them in.
     *
     * @return list<string>
     */
    public function autoloadFiles(): array
    {
        if (!class_exists(ClassLoader::class, autoload: false)) {
            return [];
        }

        $files = [];
        foreach (array_keys(ClassLoader::getRegisteredLoaders()) as $directory) {
            $file = $directory . '/autoload.php';
            if (is_file($file)) {
                // The newest comes first here since it is asked first for a class.
                array_unshift(
                    $files,
                    $file,
                );
            }
        }

        return $files;
    }

    /**
     * The file name of the script PHP was started with.
     */
    public function script(): string
    {
        $script = $_SERVER['SCRIPT_NAME'] ?? '';

        return is_string($script)
            ? basename($script)
            : '';
    }
}
