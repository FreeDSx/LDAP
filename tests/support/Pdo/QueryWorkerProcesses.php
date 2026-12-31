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
 * The query workers a server started, or this process when no server is named.
 */
final class QueryWorkerProcesses
{
    /**
     * @return list<int>
     */
    public static function ids(?int $serverPid = null): array
    {
        exec(
            self::lookup($serverPid ?? (int) getmypid()),
            $ids,
        );

        return array_map(
            intval(...),
            $ids,
        );
    }

    public static function kill(?int $serverPid = null): void
    {
        if (PHP_OS_FAMILY !== 'Windows') {
            self::signal(
                9,
                $serverPid,
            );

            return;
        }

        foreach (self::ids($serverPid) as $id) {
            exec(sprintf(
                'taskkill /F /PID %d',
                $id,
            ));
        }
    }

    public static function signal(
        int $signal,
        ?int $serverPid = null,
    ): void {
        foreach (self::ids($serverPid) as $id) {
            posix_kill(
                $id,
                $signal,
            );
        }
    }

    private static function lookup(int $parentPid): string
    {
        if (PHP_OS_FAMILY === 'Windows') {
            return sprintf(
                'powershell -NoProfile -Command "(Get-CimInstance Win32_Process'
                    . ' -Filter \'ParentProcessId=%d AND Name=\'\'%s\'\'\').ProcessId"',
                $parentPid,
                basename(PHP_BINARY),
            );
        }

        // Finds a worker by its script until it has a name, and never the shell that runs the lookup.
        return sprintf(
            'pgrep -P %d -f "query[- ]worker"',
            $parentPid,
        );
    }
}
