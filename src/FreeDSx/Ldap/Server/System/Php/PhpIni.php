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

use function filter_var;
use function ini_get;
use function ini_parse_quantity;
use function ini_set;
use function php_ini_loaded_file;

use const FILTER_VALIDATE_BOOL;

/**
 * The PHP settings in effect for this process.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PhpIni
{
    /**
     * The original value of each setting changed for some work, then the values of the work in progress.
     *
     * @var array<string, array<int, string>>
     */
    private array $temporary = [];

    public function __construct(private readonly PhpRuntime $runtime = new PhpRuntime()) {}

    /**
     * The path of the configuration file, or null when none was loaded.
     */
    public function file(): ?string
    {
        return php_ini_loaded_file() ?: null;
    }

    /**
     * The value of the setting, or an empty string when it has none.
     */
    public function get(string $name): string
    {
        return (string) ini_get($name);
    }

    /**
     * The bytes of a size such as 128M, or null when the setting has no value.
     */
    public function getBytes(string $name): ?int
    {
        $size = $this->get($name);

        return $size === ''
            ? null
            : ini_parse_quantity($size);
    }

    public function isEnabled(string $name): bool
    {
        return filter_var(
            $this->get($name),
            FILTER_VALIDATE_BOOL,
        );
    }

    /**
     * Whether the configuration lets this process change its settings.
     */
    public function canSet(): bool
    {
        return $this->runtime->hasFunction('ini_set');
    }

    /**
     * Changes the setting for this process, or returns false when PHP refuses.
     */
    public function set(
        string $name,
        string $value,
    ): bool {
        if (!$this->canSet()) {
            return false;
        }

        return @ini_set(
            $name,
            $value,
        ) !== false;
    }

    /**
     * Turns the setting on for this process, or returns false when PHP refuses.
     */
    public function enable(string $name): bool
    {
        return $this->set(
            $name,
            '1',
        );
    }

    /**
     * Runs the work with the setting changed where PHP allows it, and puts the old value back after the last of such work.
     *
     * @template TResult
     *
     * @param callable(): TResult $work
     *
     * @return TResult
     */
    public function with(
        string $name,
        string $value,
        callable $work,
    ): mixed {
        $original = $this->get($name);
        if (!$this->set($name, $value)) {
            return $work();
        }

        $this->temporary[$name] ??= [$original];
        $this->temporary[$name][] = $value;
        $key = array_key_last($this->temporary[$name]);

        try {
            return $work();
        } finally {
            $this->putBack(
                $name,
                $key,
            );
        }
    }

    private function putBack(
        string $name,
        int $key,
    ): void {
        unset($this->temporary[$name][$key]);
        $this->set(
            $name,
            (string) end($this->temporary[$name]),
        );

        if (count($this->temporary[$name]) === 1) {
            unset($this->temporary[$name]);
        }
    }
}
