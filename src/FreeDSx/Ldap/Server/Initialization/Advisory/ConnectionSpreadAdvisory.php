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

namespace FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\ServerRunner\Worker\WorkerLimit;

/**
 * Several Swoole workers add no capacity on a platform that gives every connection on their shared port to one.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConnectionSpreadAdvisory implements AdvisoryInterface
{
    public function __construct(
        private WorkerLimit $limit,
        private bool $platformSpreadsConnections,
    ) {}

    public function warnings(): array
    {
        if ($this->platformSpreadsConnections || !$this->limit->bindsEachWorker()) {
            return [];
        }

        return [
            InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::ConnectionsNotSpread,
                ['requested_workers' => $this->limit->requested()],
            ),
        ];
    }
}
