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
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use Swoole\Coroutine;
use Swoole\Coroutine\Channel;
use Throwable;

use const SWOOLE_CHANNEL_CLOSED;

/**
 * Runs periodic and long-lived background tasks as background coroutines under Swoole.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class SwooleBackgroundTasks implements BackgroundTasksInterface
{
    private bool $stopping = false;

    /**
     * @var list<Channel<mixed>>
     */
    private array $wakeups = [];

    /**
     * @param list<PeriodicTask> $periodicTasks
     * @param list<LongLivedTask> $longLivedTasks
     */
    public function __construct(
        private readonly array $periodicTasks,
        private readonly array $longLivedTasks,
        private readonly TaskLifecycle $lifecycle = new TaskLifecycle(),
    ) {}

    public function onChildStart(Closure $onStart): void
    {
        // Coroutine workers share the parent's memory; there is nothing to release.
    }

    public function start(): void
    {
        foreach ($this->periodicTasks as $task) {
            $this->startPeriodic($task);
        }
        foreach ($this->longLivedTasks as $task) {
            Coroutine::create(fn() => $this->runLongLived($task));
        }
    }

    public function tick(): void
    {
        // Coroutines are self-managing; there is nothing to reap between accepts.
    }

    public function releaseInherited(): void
    {
        // Coroutine tasks hold no channels to a parent; there is nothing to release.
    }

    public function stop(): void
    {
        $this->stopping = true;

        // Closing wakes each periodic wait from any context, where a push outside a coroutine is a fatal error.
        foreach ($this->wakeups as $wakeup) {
            $wakeup->close();
        }
        foreach ($this->longLivedTasks as $task) {
            if ($task->stop !== null) {
                ($task->stop)();
            }
        }
    }

    private function startPeriodic(PeriodicTask $task): void
    {
        $wakeup = new Channel(1);
        $this->wakeups[] = $wakeup;

        Coroutine::create(function () use ($task, $wakeup): void {
            while (!$this->stopping) {
                $wakeup->pop($task->intervalSeconds);
                // A stop closes the channel, which ends the wait early as an elapsed interval would.
                if ($wakeup->errCode === SWOOLE_CHANNEL_CLOSED) {
                    break;
                }

                $error = $this->attempt($task->run);
                if ($error !== null) {
                    $this->lifecycle->logFailure(
                        $task->name,
                        TaskFailedReason::Error,
                        cause: $error,
                    );
                }
            }
        });
    }

    private function runLongLived(LongLivedTask $task): void
    {
        $this->lifecycle->started($task->name);
        $error = $this->attempt($task->run);

        if ($this->stopping && $error !== null) {
            $this->lifecycle->logFailure(
                $task->name,
                TaskFailedReason::Error,
                cause: $error,
            );
        }
        if ($this->stopping) {
            $this->lifecycle->stopped($task->name);

            return;
        }

        $this->lifecycle->failed(
            $task->name,
            $error === null
                ? TaskFailedReason::Exited
                : TaskFailedReason::Error,
            cause: $error,
        );
    }

    /**
     * Runs a task body, catching what it throws so an unhandled exception does not silently kill the coroutine.
     *
     * @param Closure(): void $run
     */
    private function attempt(Closure $run): ?Throwable
    {
        try {
            $run();
        } catch (Throwable $e) {
            return $e;
        }

        return null;
    }
}
