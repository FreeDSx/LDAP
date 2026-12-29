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

namespace Tests\Support\FreeDSx\Ldap\Pdo;

use function array_map;
use function basename;
use function exec;
use function getmypid;
use function posix_kill;
use function sprintf;

use const PHP_BINARY;
use const PHP_OS_FAMILY;

/**
 * The query workers this process started.
 */
final class QueryWorkerProcesses
{
    /**
     * @return list<int>
     */
    public static function ids(): array
    {
        exec(
            self::lookup(),
            $ids,
        );

        return array_map(
            intval(...),
            $ids,
        );
    }

    public static function kill(): void
    {
        if (PHP_OS_FAMILY !== 'Windows') {
            self::signal(9);

            return;
        }

        foreach (self::ids() as $id) {
            exec(sprintf(
                'taskkill /F /PID %d',
                $id,
            ));
        }
    }

    public static function signal(int $signal): void
    {
        foreach (self::ids() as $id) {
            posix_kill(
                $id,
                $signal,
            );
        }
    }

    private static function lookup(): string
    {
        if (PHP_OS_FAMILY === 'Windows') {
            return sprintf(
                'powershell -NoProfile -Command "(Get-CimInstance Win32_Process'
                    . ' -Filter \'ParentProcessId=%d AND Name=\'\'%s\'\'\').ProcessId"',
                getmypid(),
                basename(PHP_BINARY),
            );
        }

        // The brackets keep the pattern from matching the shell that runs the lookup.
        return sprintf(
            'pgrep -P %d -f "[w]orker\.php"',
            getmypid(),
        );
    }
}
