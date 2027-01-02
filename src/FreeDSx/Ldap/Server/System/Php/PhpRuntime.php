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

use function array_keys;
use function array_unshift;
use function basename;
use function class_exists;
use function defined;
use function extension_loaded;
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
    public function hasExtension(string $name): bool
    {
        return extension_loaded($name);
    }

    /**
     * Whether the function exists, and is not disabled in the configuration.
     */
    public function hasFunction(string $name): bool
    {
        return function_exists($name);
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
