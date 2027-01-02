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

use Tests\Support\FreeDSx\Ldap\Server\System\OperatingSystem;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\WindowsProcesses;

use function array_map;
use function exec;
use function getmypid;
use function posix_kill;
use function sprintf;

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
        $parentPid = $serverPid ?? (int) getmypid();
        if (OperatingSystem::isWindows()) {
            return WindowsProcesses::startedBy($parentPid);
        }

        // Finds a worker by its script until it has a name, and never the shell that runs the lookup.
        exec(
            sprintf(
                'pgrep -P %d -f "query[- ]worker"',
                $parentPid,
            ),
            $ids,
        );

        return array_map(
            intval(...),
            $ids,
        );
    }

    public static function kill(?int $serverPid = null): void
    {
        if (!OperatingSystem::isWindows()) {
            self::signal(
                9,
                $serverPid,
            );

            return;
        }

        foreach (self::ids($serverPid) as $id) {
            WindowsProcesses::kill($id);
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
}
