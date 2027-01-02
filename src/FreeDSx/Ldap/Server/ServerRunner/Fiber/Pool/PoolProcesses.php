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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ProcessLostReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Socket\SocketServerInterface;
use Throwable;

/**
 * What the process in each place of a pool does, and what it ends with.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PoolProcesses
{
    /**
     * Neither PHP nor Windows ends a process with this by itself.
     */
    public const REPORTED_ERROR_EXIT_CODE = 70;

    /**
     * @param list<PooledProcessInterface> $processes
     */
    public function __construct(
        private array $processes,
        private EventLogger $events,
    ) {}

    public function name(int $id): string
    {
        return $this->processes[$id]->name($id);
    }

    /**
     * @param SocketServerInterface $listener Shared with the other processes of the pool.
     * @param bool $replacesLost Whether the process it replaces ended unexpectedly.
     * @return int The exit code for the process.
     */
    public function run(
        int $id,
        SocketServerInterface $listener,
        bool $replacesLost,
    ): int {
        try {
            $this->processes[$id]->run(
                $id,
                $listener,
                $replacesLost,
            );
        } catch (Throwable $e) {
            $this->events->record(
                ServerEvent::ProcessLost,
                [
                    'worker_id' => $id,
                    EventContext::REASON => ProcessLostReason::Error->value,
                ],
                cause: $e,
            );

            return self::REPORTED_ERROR_EXIT_CODE;
        }

        return 0;
    }
}
