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

use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequestSize;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;
use FreeDSx\Ldap\Server\Logging\ConcurrencyLimitReason;
use FreeDSx\Ldap\Server\System\Resources\ConnectionCapacity;

/**
 * A held request size smaller than what the largest request allowed holds refuses that request every time.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class HeldRequestSizeAdvisory implements AdvisoryInterface
{
    /**
     * @param ConnectionCapacity $capacity read when warning, after the baseline is recorded.
     */
    public function __construct(
        private NetworkConfig $network,
        private ConnectionCapacity $capacity,
        private HeldRequestSize $size,
    ) {}

    public function warnings(): array
    {
        $heldRequestSize = $this->capacity->maxHeldRequestSize($this->network);

        $isLargeEnough = $heldRequestSize === 0
            ? !$this->capacity->isHeldSizeUncounted($this->network)
            : $this->neededSize() <= $heldRequestSize;

        if ($isLargeEnough) {
            return [];
        }

        return [
            InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::HeldRequestSize,
                [
                    'max_held_request_size' => $heldRequestSize,
                    'max_request_size' => $this->network->getMaxRequestSize(),
                ],
            ),
        ];
    }

    /**
     * What the largest request holds once decoded, or only while it arrives when the server's memory is shared out.
     */
    private function neededSize(): int
    {
        $maxRequestSize = $this->network->getMaxRequestSize();
        if ($maxRequestSize > 0 && $this->capacity->sizesHeldRequests($this->network)) {
            return HeldRequests::admissionCost($maxRequestSize);
        }

        return $this->size->largestHeld(
            $maxRequestSize,
            $this->network->getMaxRequestElements(),
        );
    }
}
