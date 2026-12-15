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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole\Process;

/**
 * Signals and reaps the child processes of the process that runs it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ProcessControlInterface
{
    /**
     * Sends a signal to a process, returning false when it could not be sent.
     */
    public function signal(
        int $pid,
        int $signal,
    ): bool;

    /**
     * Whether a child has ended without being reaped, false wherever the system cannot tell.
     */
    public function isZombie(int $pid): bool;

    /**
     * Reaps each of these children from inside a coroutine, waiting at most the timeout in seconds for any still running.
     *
     * @param list<int> $pids
     */
    public function reap(
        array $pids,
        float $timeout,
    ): void;
}
