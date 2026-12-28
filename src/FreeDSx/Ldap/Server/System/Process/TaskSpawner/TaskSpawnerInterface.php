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

namespace FreeDSx\Ldap\Server\System\Process\TaskSpawner;

use Closure;

/**
 * Starts tasks that run alongside each other in one process.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface TaskSpawnerInterface
{
    /**
     * Starts a task without waiting for it, at once or when the caller next waits.
     *
     * @param Closure(): void $task Must not throw.
     * @throws TaskNotStartedException when there is no memory for it.
     */
    public function spawn(Closure $task): void;
}
