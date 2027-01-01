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

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ProcessLostReason;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\PooledProcessInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\ProcessStarterInterface;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Pool\RunningProcessInterface;
use FreeDSx\Ldap\Server\System\Process\Child\ChildForker;
use FreeDSx\Socket\SocketServerInterface;
use Throwable;

/**
 * Forks the processes of a pool.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ForkedProcessStarter implements ProcessStarterInterface
{
    /**
     * @param list<PooledProcessInterface> $processes What the process does in each place of the pool.
     */
    public function __construct(
        private array $processes,
        private ChildForker $forker,
        private EventLogger $events,
    ) {}

    public function start(
        int $id,
        SocketServerInterface $listener,
        bool $replacesLost,
    ): RunningProcessInterface {
        $child = $this->forker->start(
            $this->processes[$id]->name($id),
            fn() => $this->run(
                $id,
                $listener,
                $replacesLost,
            ),
        );

        return new ForkedProcess($child);
    }

    private function run(
        int $id,
        SocketServerInterface $listener,
        bool $replacesLost,
    ): never {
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

            exit(self::REPORTED_ERROR_EXIT_CODE);
        }

        exit(0);
    }
}
