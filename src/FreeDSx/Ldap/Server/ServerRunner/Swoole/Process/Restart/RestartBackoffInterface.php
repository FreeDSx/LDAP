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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\Restart;

/**
 * Delays a worker that is restarting, before it serves anything.
 *
 * @internal
 */
interface RestartBackoffInterface
{
    /**
     * Waits as long as the worker's restarts call for, returning early once it is stopped.
     */
    public function awaitStart(int $workerId): void;

    /**
     * Ends the wait in progress, and any later one, for a worker that is shutting down.
     */
    public function stop(): void;
}
