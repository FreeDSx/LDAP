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

namespace FreeDSx\Ldap\Server\Metrics\Observation;

/**
 * A long-lived background task that started, restarted, failed or stopped.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class TaskObservation implements MetricObservationInterface
{
    /**
     * @param int $at When it happened (Unix timestamp).
     * @param bool $isRestart Whether the task started again after it ended.
     */
    public function __construct(
        public string $task,
        public TaskState $state,
        public int $at,
        public bool $isRestart = false,
    ) {}
}
