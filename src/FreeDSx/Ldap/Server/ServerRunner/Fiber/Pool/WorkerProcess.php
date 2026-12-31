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

use FreeDSx\Ldap\Server\ServerRunner\Fiber\ServerRunner;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessCounters;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\ProcessMetrics;
use FreeDSx\Ldap\Server\ServerRunner\Fiber\Shared\WorkerBalance;
use FreeDSx\Socket\SocketServerInterface;

/**
 * Serves some of the clients of a pool.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WorkerProcess implements PooledProcessInterface
{
    /**
     * @param ?ProcessMetrics $metrics What cn=monitor reads of the processes, or null when it is disabled.
     */
    public function __construct(
        private ProcessCounters $counters,
        private WorkerServerConfiguration $configuration,
        private ServerRunner $server,
        private WorkerBalance $balance,
        private ?ProcessMetrics $metrics,
    ) {}

    public function name(int $id): string
    {
        return 'worker ' . $id;
    }

    /**
     * Ends at once when it cannot load the configuration the other workers serve, and is tried again after a delay.
     */
    public function run(
        int $id,
        SocketServerInterface $listener,
        bool $replacesLost,
    ): void {
        $this->counters->claim($id);
        $this->metrics?->beginWorker($id);

        if ($this->configuration->adoptOnStart($id)) {
            $this->server->serve(new SharedListener(
                $listener,
                $this->balance,
            ));
        }
    }
}
