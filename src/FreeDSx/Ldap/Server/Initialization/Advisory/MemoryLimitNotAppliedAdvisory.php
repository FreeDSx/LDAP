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
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;

/**
 * PHP can refuse or lower the memory limit a process sets for itself.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryLimitNotAppliedAdvisory implements AdvisoryInterface
{
    /**
     * @param SystemResources $resources read when warning, after the server's memory limit is applied.
     */
    public function __construct(
        private ServerMemory $memory,
        private SystemResources $resources,
    ) {}

    public function warnings(): array
    {
        $share = $this->memory->processShare();
        if ($share === null || $this->memory->isProcessLimited()) {
            return [];
        }

        return [
            InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::MemoryLimitNotApplied,
                [
                    'memory_limit' => $this->resources->memoryLimit()->getBytes(),
                    'requested_memory_limit' => $share,
                ],
            ),
        ];
    }
}
