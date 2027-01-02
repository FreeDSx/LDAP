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

namespace Tests\Support\FreeDSx\Ldap;

use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Server\System\OperatingSystem;

use function fclose;
use function file_exists;
use function flock;
use function fopen;
use function function_exists;
use function getenv;
use function implode;
use function ini_get;
use function is_dir;
use function is_writable;
use function pcntl_exec;
use function proc_close;
use function proc_open;
use function sprintf;
use function sys_get_temp_dir;

/**
 * Runs PHP with the given arguments while holding a test slot that no other run on the machine holds.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class IsolatedTestRun
{
    /**
     * Settings Composer gives the PHP it starts, passed on to the run in place of php.ini's.
     */
    private const INHERITED_SETTINGS = [
        'allow_url_fopen',
        'disable_functions',
        'memory_limit',
    ];

    /**
     * Runs the arguments under this PHP binary with the lowest free slot held for as long as the run lives.
     *
     * @param list<string> $phpArguments
     *
     * @throws RuntimeException when no slot can be claimed or the run cannot start
     */
    public function run(array $phpArguments): int
    {
        [$slot, $lock] = $this->claimSlot();
        $arguments = [
            ...$this->inheritedSettings(),
            ...$phpArguments,
        ];
        $environment = [
            ...getenv(),
            TestWorker::SLOT_VARIABLE => (string) $slot,
        ];

        if (function_exists('pcntl_exec')) {
            $this->takeOver(
                $arguments,
                $environment,
            );
        }
        $exitCode = $this->runAsChild(
            $arguments,
            $environment,
        );
        fclose($lock);

        return $exitCode;
    }

    /**
     * Replaces this process with the run, keeping it under the one Composer signals and the slot's lock open across it.
     *
     * @param list<string> $arguments
     * @param array<string, string> $environment
     *
     * @throws RuntimeException when the process cannot be replaced
     */
    private function takeOver(
        array $arguments,
        array $environment,
    ): never {
        pcntl_exec(
            PHP_BINARY,
            $arguments,
            $environment,
        );

        throw new RuntimeException('The test run could not take over the wrapper process.');
    }

    /**
     * Runs the arguments as a child process where this one cannot be replaced, returning its exit code.
     *
     * @param list<string> $arguments
     * @param array<string, string> $environment
     *
     * @throws RuntimeException when the run cannot start
     */
    private function runAsChild(
        array $arguments,
        array $environment,
    ): int {
        $process = proc_open(
            [PHP_BINARY, ...$arguments],
            [STDIN, STDOUT, STDERR],
            $pipes,
            null,
            $environment,
        );

        if ($process === false) {
            throw new RuntimeException('The test run could not be started.');
        }

        return proc_close($process);
    }

    /**
     * The lowest slot no other run holds, with the open lock that keeps it claimed.
     *
     * @return array{int, resource}
     *
     * @throws RuntimeException when no slot can be claimed
     */
    private function claimSlot(): array
    {
        $directory = $this->lockDirectory();
        $opened = false;

        for ($slot = 1; $slot <= TestWorker::SLOTS; $slot++) {
            $lock = $this->openLock(sprintf(
                '%s/freedsx_test_slot_%d.lock',
                $directory,
                $slot,
            ));

            if ($lock === false) {
                continue;
            }
            $opened = true;

            if (flock($lock, LOCK_EX | LOCK_NB)) {
                return [$slot, $lock];
            }
            fclose($lock);
        }

        $this->failToClaim(
            $directory,
            $opened,
        );
    }

    /**
     * @throws RuntimeException naming whether the slots were all held or none could be opened
     */
    private function failToClaim(
        string $directory,
        bool $opened,
    ): never {
        throw new RuntimeException(sprintf(
            $opened
                ? 'Every one of the %d test slot locks under %s is held by another run.'
                : 'None of the %d test slot locks under %s could be opened.',
            TestWorker::SLOTS,
            $directory,
        ));
    }

    /**
     * The lock file opened for locking, read-only when another user's file cannot be opened for writing.
     *
     * @return resource|false
     */
    private function openLock(string $path): mixed
    {
        // A lock needs no write access, and opening another user's lock to write would only warn and fail.
        return file_exists($path) && !is_writable($path)
            ? fopen(
                $path,
                'r',
            )
            : fopen(
                $path,
                'c',
            );
    }

    /**
     * The directory the slot locks live in: machine-wide /tmp on POSIX, like the ports they guard, else the temp dir.
     *
     * @throws RuntimeException when neither can hold the locks
     */
    private function lockDirectory(): string
    {
        $candidates = OperatingSystem::isWindows()
            ? [sys_get_temp_dir()]
            : ['/tmp', sys_get_temp_dir()];

        foreach ($candidates as $directory) {
            if (is_dir($directory) && is_writable($directory)) {
                return $directory;
            }
        }

        throw new RuntimeException(sprintf(
            'No directory can hold the test slot locks; tried %s.',
            implode(
                ', ',
                $candidates,
            ),
        ));
    }

    /**
     * The inherited settings as Composer set them for this process, as PHP arguments.
     *
     * @return list<string>
     */
    private function inheritedSettings(): array
    {
        $settings = [];

        foreach (self::INHERITED_SETTINGS as $name) {
            $value = ini_get($name);

            if ($value === false) {
                continue;
            }
            $settings[] = '-d';
            $settings[] = $name . '=' . $value;
        }

        return $settings;
    }
}
