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

namespace FreeDSx\Ldap\Server\Configuration\Setup;

use Closure;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ServerOptions;

use function is_file;
use function is_readable;
use function realpath;
use function sprintf;

/**
 * A PHP file returning the function that sets a user's own objects on the options.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SetupFile
{
    public readonly string $path;

    /**
     * @var array<string, Closure>
     */
    private static array $loaded = [];

    /**
     * @throws InvalidArgumentException when the file is missing or not readable
     */
    public function __construct(string $path)
    {
        if (!is_file($path) || !is_readable($path)) {
            throw new InvalidArgumentException(sprintf(
                'The setup file "%s" is missing or not readable.',
                $path,
            ));
        }

        // A process with another working directory needs the full path, and a file in a PHAR has none.
        $this->path = realpath($path) ?: $path;
    }

    /**
     * @throws InvalidArgumentException when the file returns no function
     */
    public function run(ServerOptions|ProxyOptions $options): void
    {
        // Loaded once since PHP stops when a file declares a class a second time.
        $setup = self::$loaded[$this->path] ??= $this->load();
        $setup($options);
    }

    /**
     * @throws InvalidArgumentException
     */
    private function load(): Closure
    {
        $setup = require $this->path;

        return $setup instanceof Closure
            ? $setup
            : throw new InvalidArgumentException(sprintf(
                'The setup file "%s" must return a function that takes the options.',
                $this->path,
            ));
    }
}
