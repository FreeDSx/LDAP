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

/**
 * Mutable runtime scheduling state for one forked periodic task.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PeriodicTaskState
{
    public ?ChildProcess $child = null;

    public function __construct(public float $lastRunAt) {}
}
