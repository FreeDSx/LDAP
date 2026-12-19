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
use FreeDSx\Ldap\Server\System\Resources\MemoryLimit;

/**
 * Warns when the memory limit is below the documented minimum.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryMinimumAdvisory implements AdvisoryInterface
{
    public function __construct(private MemoryLimit $memoryLimit) {}

    public function warnings(): array
    {
        if (!$this->memoryLimit->isBelowRecommendedMinimum()) {
            return [];
        }

        return [
            InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::MemoryBelowMinimum,
                [
                    'memory_limit' => $this->memoryLimit->getBytes(),
                    'recommended_memory_limit' => MemoryLimit::RECOMMENDED_MINIMUM,
                ],
            ),
        ];
    }
}
