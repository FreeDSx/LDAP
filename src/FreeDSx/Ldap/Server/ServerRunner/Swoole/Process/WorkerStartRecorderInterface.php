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
 * Records, in a worker that can already handle a shutdown signal, that the master may now stop it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface WorkerStartRecorderInterface
{
    /**
     * Records the worker's start, returning false when the pool began stopping before the master could signal it.
     */
    public function recordStart(int $workerId): bool;

    /**
     * Whether the worker's previous process ended without recording its finish, as only a killed or crashed one does.
     */
    public function previousWasLost(int $workerId): bool;
}
