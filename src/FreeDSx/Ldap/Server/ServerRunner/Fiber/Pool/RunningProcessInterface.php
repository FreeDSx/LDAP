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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;

/**
 * What a pool can tell one of its processes, and how it learns that the process has ended.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface RunningProcessInterface
{
    /**
     * Has it catch up with the newest reload of the pool.
     */
    public function reload(): void;

    /**
     * Has it finish its work and end.
     */
    public function stop(): void;

    /**
     * How it ended, or null while it runs.
     */
    public function reap(): ?ChildExit;

    /**
     * Ends it whatever it does, without waiting until it is gone.
     */
    public function kill(): void;

    /**
     * Returns once it is gone.
     */
    public function awaitEnd(): void;
}
