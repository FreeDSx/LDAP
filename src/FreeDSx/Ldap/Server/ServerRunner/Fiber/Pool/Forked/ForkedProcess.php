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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Forked;

use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\RunningProcessInterface;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;

use const SIGHUP;

/**
 * A forked process of a pool, told what to do by signals.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ForkedProcess implements RunningProcessInterface
{
    private bool $isStopping = false;

    public function __construct(private readonly ChildProcess $child) {}

    public function reload(): void
    {
        $this->child->signal(SIGHUP);
    }

    public function stop(): void
    {
        $this->isStopping = true;
        $this->child->stop();
    }

    public function reap(): ?ChildExit
    {
        $exit = $this->child->reap();

        // An exiting process has no signal handlers left and dies from the signal.
        return $this->isStopping && $exit?->isFromSigTerm()
            ? new ChildExit(exitCode: 0)
            : $exit;
    }

    public function kill(): void
    {
        $this->child->kill();
    }

    public function awaitEnd(): void
    {
        $this->child->awaitEnd();
    }
}
