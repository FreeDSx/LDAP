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

use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

/**
 * A process that clients share holds all of their memory and can reach the memory limit first.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryLimitAdvisory implements AdvisoryInterface
{
    /**
     * @param SystemResources $resources read when warning, after the baseline is recorded.
     */
    public function __construct(
        private ServerListenerOptionsInterface $options,
        private SystemResources $resources,
        private RequestBudget $budget,
        private ConnectionCeiling $ceiling = new ConnectionCeiling(),
    ) {}

    public function warnings(): array
    {
        if (!$this->options->getRunnerConfig()->sharesProcess()) {
            return [];
        }

        $network = $this->options->getNetworkConfig();
        $maxConnections = $network->getMaxConnections();
        $heldRequestSize = $this->budget->limitFor($network->getMaxHeldRequestSize());
        $isReached = $this->resources->memoryLimit()->isReachedBefore(
            $this->ceiling->shareOf($maxConnections),
            $heldRequestSize,
            $this->resources->baseline(),
        );

        if (!$isReached) {
            return [];
        }

        return [
            InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::MemoryLimit,
                [
                    'memory_limit' => $this->resources->memoryLimit()->getBytes(),
                    'max_connections' => $this->ceiling->applyTo($maxConnections),
                    'max_held_request_size' => $heldRequestSize,
                ],
            ),
        ];
    }
}
