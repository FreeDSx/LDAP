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

namespace FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

use function intdiv;
use function sprintf;

/**
 * The memory limit must leave room, once the server is ready, for one request of the largest size allowed.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class MemoryHeadroomRequirement implements RequirementInterface
{
    private const MEBIBYTE = 1_048_576;

    public function __construct(
        private ServerListenerOptionsInterface $options,
        private SystemResources $resources,
    ) {}

    public function assertMet(): void
    {
        $headroom = $this->resources->memoryHeadroom();
        $maxRequestSize = $this->options->getNetworkConfig()->getMaxRequestSize();

        if ($headroom === null || $maxRequestSize === 0) {
            return;
        }
        $cost = HeldRequests::admissionCost($maxRequestSize);

        if ($cost <= $headroom) {
            return;
        }

        throw new RuntimeException(sprintf(
            'The memory limit leaves %d bytes once the server is ready, too little to hold a request of the largest '
            . 'size allowed (%d bytes). Raise the memory limit to at least %dM, or lower the largest request size.',
            $headroom,
            $maxRequestSize,
            $this->limitAdmitting($cost),
        ));
    }

    /**
     * The limit in MiB that would admit the request.
     */
    private function limitAdmitting(int $cost): int
    {
        $needed = $this->options->getNetworkConfig()->getMaxHeldRequestSize() === null
            ? 2 * $cost
            : $cost;

        return intdiv(
            $this->resources->baseline() + $needed + self::MEBIBYTE - 1,
            self::MEBIBYTE,
        );
    }
}
