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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\Started;

use Closure;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals\ServerSignalsInterface;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\System\Files\SharedFile;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;

/**
 * Stops and reloads when the pool says it, and stops when the pool is gone.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ControlSignals implements ServerSignalsInterface
{
    private const POOL_CHECK_SECONDS = 1.0;

    private bool $isWaitEnded = false;

    /**
     * @param SharedFile $poolLock Held by the pool for as long as it lives.
     */
    public function __construct(
        private readonly ControlConnection $pool,
        private readonly SharedFile $poolLock,
        private readonly EventLoopTaskSpawner $tasks,
        private readonly StoppableSleeperInterface $sleeper,
    ) {}

    public function listen(
        Closure $onShutdown,
        Closure $onReload,
    ): void {
        $this->tasks->spawn(fn() => $this->follow(
            $onShutdown,
            $onReload,
        ));
        $this->tasks->spawn(fn() => $this->outlivePool($onShutdown));
    }

    public function endWait(): void
    {
        $this->isWaitEnded = true;
        $this->pool->close();
        $this->sleeper->stop();
    }

    public function restore(): void
    {
        $this->endWait();
    }

    /**
     * @param Closure(array<string, scalar>): void $onShutdown
     * @param Closure(): void $onReload
     */
    private function follow(
        Closure $onShutdown,
        Closure $onReload,
    ): void {
        while (($message = $this->pool->receive()) === ControlMessage::Reload) {
            $onReload();
        }

        $this->shutDown(
            $onShutdown,
            $message === null ? 'pool_gone' : 'pool_stopping',
        );
    }

    /**
     * Windows keeps the connection to a lost pool open for as long as a process started after this one runs.
     *
     * @param Closure(array<string, scalar>): void $onShutdown
     */
    private function outlivePool(Closure $onShutdown): void
    {
        while (!$this->isWaitEnded && !$this->poolLock->tryLock()) {
            $this->sleeper->sleep(self::POOL_CHECK_SECONDS);
        }
        $this->poolLock->unlock();

        $this->shutDown(
            $onShutdown,
            'pool_gone',
        );
    }

    /**
     * @param Closure(array<string, scalar>): void $onShutdown
     */
    private function shutDown(
        Closure $onShutdown,
        string $reason,
    ): void {
        if ($this->isWaitEnded) {
            return;
        }
        $this->endWait();

        $onShutdown([EventContext::REASON => $reason]);
    }
}
