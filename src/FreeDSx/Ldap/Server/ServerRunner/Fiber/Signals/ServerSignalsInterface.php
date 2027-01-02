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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals;

use Closure;

/**
 * How the operating system asks a running server to stop or reload.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ServerSignalsInterface
{
    /**
     * Neither closure may wait since each can run in the middle of anything.
     *
     * @param Closure(array<string, scalar>): void $onShutdown Given what the shutdown is logged with.
     * @param Closure(): void $onReload
     */
    public function listen(
        Closure $onShutdown,
        Closure $onReload,
    ): void;

    /**
     * Ends any task that still waits for them and would keep the event loop running.
     */
    public function endWait(): void;

    /**
     * Stops listening and puts the earlier handlers back, except on Windows where PHP cannot tell what they were.
     */
    public function restore(): void;
}
