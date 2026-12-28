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

use Closure;
use FreeDSx\Ldap\Server\Configuration\ReloadRequesterInterface;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\EventLoopTaskSpawner;
use FreeDSx\Ldap\Server\System\Process\TaskSpawner\WaitingTask;

/**
 * Has the server reload in a task of its own, one reload at a time.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ReloadRequester implements ReloadRequesterInterface
{
    /**
     * @var ?Closure(): void
     */
    private ?Closure $reload = null;

    private ?WaitingTask $task = null;

    private bool $isRequested = false;

    public function __construct(private readonly EventLoopTaskSpawner $tasks) {}

    /**
     * Starts the task that reloads, before a full server leaves no memory for it.
     *
     * @param Closure(): void $reload
     */
    public function start(Closure $reload): void
    {
        $this->reload = $reload;
        $this->task = $this->tasks->spawnWaiting();
    }

    /**
     * A reload already running may have read its settings too early, and is followed by one more.
     */
    public function request(): void
    {
        if ($this->task === null || $this->isRequested) {
            return;
        }

        $this->isRequested = true;
        $this->task->run($this->reload(...));
    }

    public function stop(): void
    {
        $this->task?->stop();
    }

    private function reload(): void
    {
        $this->isRequested = false;
        $this->reload?->__invoke();
    }
}
