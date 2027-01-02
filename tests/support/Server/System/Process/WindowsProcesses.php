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

namespace Tests\Support\FreeDSx\Ldap\Server\System\Process;

use function array_map;
use function basename;
use function exec;
use function implode;
use function sprintf;
use function str_contains;

use const PHP_BINARY;

/**
 * Finds and kills the PHP processes that another process started on Windows.
 */
final class WindowsProcesses
{
    /**
     * @return list<int>
     */
    public static function startedBy(int $processId): array
    {
        exec(
            sprintf(
                'powershell -NoProfile -Command "(Get-CimInstance Win32_Process'
                    . ' -Filter \'ParentProcessId=%d AND Name=\'\'%s\'\'\').ProcessId"',
                $processId,
                basename(PHP_BINARY),
            ),
            $ids,
        );

        return array_map(
            intval(...),
            $ids,
        );
    }

    public static function isRunning(int $processId): bool
    {
        exec(
            sprintf(
                'tasklist /NH /FI "PID eq %d"',
                $processId,
            ),
            $output,
        );

        return str_contains(
            implode($output),
            (string) $processId,
        );
    }

    public static function kill(int $processId): void
    {
        exec(sprintf(
            'taskkill /F /PID %d',
            $processId,
        ));
    }
}
