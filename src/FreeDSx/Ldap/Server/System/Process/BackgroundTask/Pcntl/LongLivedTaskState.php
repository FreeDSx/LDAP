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

namespace FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl;

use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;

/**
 * Mutable runtime state for one forked long-lived task across its restarts.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class LongLivedTaskState
{
    public ?ChildProcess $child = null;

    public float $startedAt = 0.0;

    /**
     * When the task is due to start again, or null while it runs or once stopped.
     */
    public ?float $restartAt = null;

    public function __construct(public readonly RestartTracker $restarts) {}
}
