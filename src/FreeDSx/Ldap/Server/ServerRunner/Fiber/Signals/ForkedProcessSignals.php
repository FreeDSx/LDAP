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
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;

/**
 * Listens in a forked process, and then lets in the signals held since the fork.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ForkedProcessSignals implements ServerSignalsInterface
{
    public function __construct(
        private ServerSignalsInterface $signals,
        private ChildForker $forker,
    ) {}

    public function listen(
        Closure $onShutdown,
        Closure $onReload,
    ): void {
        $this->signals->listen(
            $onShutdown,
            $onReload,
        );
        $this->forker->unblockSignals();
    }

    public function endWait(): void
    {
        $this->signals->endWait();
    }

    public function restore(): void
    {
        $this->signals->restore();
    }
}
