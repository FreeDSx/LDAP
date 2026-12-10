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

namespace FreeDSx\Ldap\Server\ServerRunner\Pcntl;

use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;

use function posix_getppid;
use function posix_kill;

use const SIGHUP;

/**
 * Sends the reload signal from a connection's process to the process that owns the server and forked it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class OwnerReloadRequester implements ReloadRequesterInterface
{
    public function __construct(private int $ownerPid) {}

    public function request(): void
    {
        // An owner that has ended may have its pid taken by an unrelated process the signal would end.
        if (posix_getppid() !== $this->ownerPid) {
            return;
        }

        posix_kill(
            $this->ownerPid,
            SIGHUP,
        );
    }
}
