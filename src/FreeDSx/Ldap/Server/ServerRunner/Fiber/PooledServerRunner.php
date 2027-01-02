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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber;

use FreeDSx\Ldap\Server\Backend\ResettableInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\ProcessPool;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ReloadRounds;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ReloadStep;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\PoolSignalsInterface;
use FreeDSx\Ldap\Server\ServerRunner\ServerRunnerInterface;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Socket\SocketServerInterface;

use function ceil;

/**
 * Has several processes serve the clients of one listener, and serves none itself.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PooledServerRunner implements ServerRunnerInterface
{
    private const POLL_SECONDS = 0.1;

    /**
     * How long past the shutdown timeout a process may take to finish stopping before it is killed.
     */
    private const GRACE_SECONDS = 3.0;

    private bool $isStopping = false;

    private bool $isReloadRequested = false;

    /**
     * The newest reload known to have worked in one of the processes.
     */
    private int $appliedRound = 0;

    /**
     * How many of the reloads the processes asked for have been passed on.
     */
    private int $askedReloads = 0;

    /**
     * @param ResettableInterface $resettable Reset before the fork since processes cannot share a connection.
     */
    public function __construct(
        private readonly SocketServerFactory $socketServerFactory,
        private readonly PoolSignalsInterface $signals,
        private readonly ProcessPool $processes,
        private readonly ReloadRounds $reloadRounds,
        private readonly ResettableInterface $resettable,
        private readonly SleeperInterface $sleeper,
        private readonly float $shutdownTimeout,
    ) {}

    public function run(): void
    {
        $listener = $this->socketServerFactory->makeAndBind();
        $this->signals->listen(
            function (): void {
                $this->isStopping = true;
            },
            function (): void {
                $this->isReloadRequested = true;
            },
        );
        $this->resettable->reset();

        try {
            $this->keepRunning($listener);
        } finally {
            $this->stop($listener);
            $this->signals->restore();
        }
    }

    private function keepRunning(SocketServerInterface $listener): void
    {
        while (true) {
            $this->processes->reap();
            // A signal to the whole process group has ended the others too, and none may be started again.
            $this->signals->dispatch();
            if ($this->isStopping) {
                return;
            }

            $this->passOnReloads();
            $this->processes->startDue($listener);
            $this->sleeper->sleep(self::POLL_SECONDS);
        }
    }

    private function passOnReloads(): void
    {
        $applied = $this->reloadRounds->newest(ReloadStep::Applied);
        $asked = $this->reloadRounds->asked();

        if ($this->isReloadRequested || $asked > $this->askedReloads) {
            $this->isReloadRequested = false;
            $this->askedReloads = $asked;
            $this->reloadRounds->request();
            $this->processes->skipDelays();
            $this->processes->reload();
        } elseif ($applied > $this->appliedRound) {
            // A process that failed the reload before now cannot know that it worked in another.
            $this->processes->reload();
        }
        $this->appliedRound = $applied;
    }

    private function stop(SocketServerInterface $listener): void
    {
        $this->processes->stop();
        // Shutting the listener down fails an accept that still waits on it.
        $this->sleeper->sleep(self::POLL_SECONDS);
        $listener->close();

        $polls = (int) ceil(($this->shutdownTimeout + self::GRACE_SECONDS) / self::POLL_SECONDS);
        try {
            while ($this->processes->isRunning() && $polls-- > 0) {
                $this->processes->reap();
                $this->sleeper->sleep(self::POLL_SECONDS);
            }
        } finally {
            $this->processes->kill();
        }
    }
}
