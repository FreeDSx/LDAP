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
 * A single process has no master to tell when it started, and receives its shutdown signal directly.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NoWorkerStartRecorder implements WorkerStartRecorderInterface
{
    public function recordStart(int $workerId): bool
    {
        return true;
    }

    public function previousWasLost(int $workerId): bool
    {
        return false;
    }
}
