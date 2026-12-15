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

namespace FreeDSx\Ldap\Server\System\Process\BackgroundTask;

use Closure;

/**
 * Manages a runner's background maintenance tasks (the journal retention sweep and the replica sync daemon).
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface BackgroundTasksInterface
{
    /**
     * Register a hook run when a child task starts. Do implementation specific cleanup / preparation here.
     *
     * @param Closure(): void $onStart
     */
    public function onChildStart(Closure $onStart): void;

    /**
     * Whether there is any task to run, as a server with none needs no process for them.
     */
    public function hasTasks(): bool;

    /**
     * Before a start in a process that replaces one that ended under its tasks: record each long-lived task as failed.
     */
    public function recordLostProcess(): void;

    /**
     * Launch the background tasks once the server is ready to accept connections.
     */
    public function start(): void;

    /**
     * Periodic upkeep driven from the accept loop: reap finished workers and re-launch interval tasks.
     */
    public function tick(): void;

    /**
     * Stop and reap all background tasks during shutdown.
     */
    public function stop(): void;

    /**
     * In a freshly forked process: close its copies of the task children's channels and forget those children.
     */
    public function releaseInherited(): void;
}
