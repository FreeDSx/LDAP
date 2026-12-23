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

use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;

/**
 * The memory set for the server can have room for fewer connections than are configured.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerMemoryLimitAdvisory implements AdvisoryInterface
{
    /**
     * @param ConnectionCapacity $capacity read when warning, after the baseline is recorded.
     */
    public function __construct(
        private NetworkConfig $network,
        private ServerMemory $memory,
        private ConnectionCapacity $capacity,
    ) {}

    public function warnings(): array
    {
        if (!$this->capacity->isLimitedByMemory($this->network)) {
            return [];
        }

        return [
            InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::ServerMemoryLimit,
                [
                    'server_memory_limit' => $this->memory->bytes(),
                    'max_connections' => $this->capacity->maxConnections($this->network),
                    'max_held_request_size' => $this->capacity->maxHeldRequestSize($this->network),
                ],
            ),
        ];
    }
}
