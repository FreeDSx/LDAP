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
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Server\Initialization\RequirementInterface;
use FreeDSx\Ldap\Server\System\Resources\ServerMemory;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\ServerListenerOptionsInterface;

use function intdiv;
use function max;
use function sprintf;

/**
 * The memory limits must leave room, once the server is ready, for one request of the largest size allowed.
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
        private ServerMemory $memory,
    ) {}

    public function assertMet(): void
    {
        $this->assertProcessHoldsOneRequest();
        $this->assertServerHoldsOneConnection();
    }

    private function assertProcessHoldsOneRequest(): void
    {
        $headroom = $this->resources->memoryHeadroom();
        $cost = $this->largestRequestCost();

        if ($headroom === null || $cost === 0 || $cost <= $headroom) {
            return;
        }
        $isShared = $this->memory->isProcessLimited();
        $needed = $this->processLimitAdmitting($cost);

        throw new RuntimeException(sprintf(
            'The memory limit leaves %d bytes once the server is ready, too little to hold a request of the largest '
            . 'size allowed (%d bytes). Raise the %s to at least %dM, or lower the largest request size.',
            $headroom,
            $this->options->getNetworkConfig()->getMaxRequestSize(),
            $isShared ? 'server memory limit' : 'memory limit',
            self::toMebibytes($isShared ? $needed * $this->memory->processes() : $needed),
        ));
    }

    private function assertServerHoldsOneConnection(): void
    {
        $left = $this->memory->leftForConnections();
        $needed = $this->memory->connectionOverhead() + $this->largestRequestCost();

        if ($left === null || $needed <= $left) {
            return;
        }

        throw new RuntimeException(sprintf(
            'The server memory limit leaves %d bytes once the server is ready, less than the %d bytes one connection '
            . 'needs. Raise the server memory limit to at least %dM.',
            max(
                0,
                $left,
            ),
            $needed,
            self::toMebibytes($this->resources->baseline() + $needed),
        ));
    }

    private function largestRequestCost(): int
    {
        $maxRequestSize = $this->options->getNetworkConfig()->getMaxRequestSize();

        return $maxRequestSize === 0
            ? 0
            : HeldRequests::admissionCost($maxRequestSize);
    }

    private function processLimitAdmitting(int $cost): int
    {
        return $this->resources->baseline() + RequestBudget::headroomAdmitting(
            $cost,
            $this->options->getNetworkConfig()->getMaxHeldRequestSize(),
        );
    }

    private static function toMebibytes(int $bytes): int
    {
        return intdiv(
            $bytes + self::MEBIBYTE - 1,
            self::MEBIBYTE,
        );
    }
}
