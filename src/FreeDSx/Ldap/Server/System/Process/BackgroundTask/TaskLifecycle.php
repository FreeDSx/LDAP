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

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskState;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use Throwable;

use function time;

/**
 * Logs and counts each start, failure and stop of a background task, the same way under every runner.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class TaskLifecycle
{
    public function __construct(
        private readonly EventLogger $events = new EventLogger(null),
        private readonly MetricsRecorderInterface $metrics = new NullMetricsRecorder(),
    ) {}

    public function started(string $task): void
    {
        $this->events->record(
            ServerEvent::TaskStarted,
            [EventContext::TASK => $task],
        );
        $this->observe(
            $task,
            TaskState::Running,
        );
    }

    /**
     * Logs a long-lived task's failure and counts it.
     *
     * @param array<string, scalar> $context
     */
    public function failed(
        string $task,
        TaskFailedReason $reason,
        array $context = [],
        ?Throwable $cause = null,
    ): void {
        $this->logFailure(
            $task,
            $reason,
            $context,
            $cause,
        );
        $this->failedAsReported($task);
    }

    /**
     * Counts a long-lived task's failure that its own process already logged.
     */
    public function failedAsReported(string $task): void
    {
        $this->observe(
            $task,
            TaskState::Failed,
        );
    }

    /**
     * Logs a failure without counting it, as for a periodic task or from within the task's own process.
     *
     * @param array<string, scalar> $context
     */
    public function logFailure(
        string $task,
        TaskFailedReason $reason,
        array $context = [],
        ?Throwable $cause = null,
    ): void {
        $this->events->record(
            ServerEvent::TaskFailed,
            [
                EventContext::TASK => $task,
                EventContext::REASON => $reason->value,
            ] + $context,
            cause: $cause,
        );
    }

    public function stopped(string $task): void
    {
        $this->events->record(
            ServerEvent::TaskStopped,
            [EventContext::TASK => $task],
        );
        $this->observe(
            $task,
            TaskState::Stopped,
        );
    }

    private function observe(
        string $task,
        TaskState $state,
    ): void {
        $this->metrics->record(new TaskObservation(
            $task,
            $state,
            time(),
        ));
    }
}
