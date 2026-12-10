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

namespace FreeDSx\Ldap\Server\ServerRunner\Swoole;

use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\ServerRunner\Swoole\Process\ProcessControlInterface;

use function getmypid;

use const SIGHUP;

/**
 * Sends the reload signal to the worker serving the request; it opens a reload round every worker follows.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WorkerReloadRequester implements ReloadRequesterInterface
{
    public function __construct(private ProcessControlInterface $processes) {}

    public function request(): void
    {
        $pid = getmypid();

        if ($pid === false) {
            return;
        }

        $this->processes->signal(
            $pid,
            SIGHUP,
        );
    }
}
