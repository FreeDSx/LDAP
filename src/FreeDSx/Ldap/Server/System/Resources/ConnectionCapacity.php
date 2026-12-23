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

namespace FreeDSx\Ldap\Server\System\Resources;

use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Server\Config\NetworkConfig;

use function intdiv;
use function max;
use function min;

/**
 * How many connections the server accepts, and what the requests of each process may hold, within the server's memory.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConnectionCapacity
{
    public function __construct(
        private ServerMemory $memory,
        private RequestBudget $budget,
    ) {}

    /**
     * The most concurrent connections the server accepts, or 0 for no limit.
     */
    public function maxConnections(NetworkConfig $network): int
    {
        $fitting = $this->fittingConnections($network);

        return $fitting !== null && $this->isLimitedByMemory($network)
            ? max(
                1,
                $fitting,
            )
            : $network->getMaxConnections();
    }

    /**
     * Whether the server's memory fits fewer connections than are configured.
     */
    public function isLimitedByMemory(NetworkConfig $network): bool
    {
        $fitting = $this->fittingConnections($network);
        $configured = $network->getMaxConnections();

        return $fitting !== null
            && ($configured <= 0 || $fitting < $configured);
    }

    /**
     * The bytes the requests of one process may hold at once, or 0 for no limit.
     */
    public function maxHeldRequestSize(NetworkConfig $network): int
    {
        $ownLimit = $this->budget->limitFor($network->getMaxHeldRequestSize());
        $share = $this->requestShare($network);

        return $share === null
            ? $ownLimit
            : min(
                $ownLimit,
                $share,
            );
    }

    /**
     * Whether the server's memory, not the process's own limit, bounds what the requests of a process hold.
     */
    public function sizesHeldRequests(NetworkConfig $network): bool
    {
        $share = $this->requestShare($network);

        return $share !== null
            && $share < $this->budget->limitFor(null);
    }

    /**
     * Whether requests may hold any amount although the server's memory is counted for each connection.
     */
    public function isHeldSizeUncounted(NetworkConfig $network): bool
    {
        return $this->memory->leftForConnections() !== null
            && $network->getMaxHeldRequestSize() === 0;
    }

    private function requestShare(NetworkConfig $network): ?int
    {
        $left = $this->memory->leftForConnections();
        if ($left === null || $network->getMaxHeldRequestSize() !== null) {
            return null;
        }
        $share = intdiv(
            $left,
            $this->maxConnections($network),
        );

        // At least one byte, as 0 means no limit.
        return max(
            1,
            $share - $this->memory->connectionOverhead(),
        );
    }

    private function fittingConnections(NetworkConfig $network): ?int
    {
        $left = $this->memory->leftForConnections();
        if ($left === null) {
            return null;
        }
        $requestRoom = $this->requestRoom($network);

        return $requestRoom > $left
            ? 0
            : intdiv(
                $left,
                $this->memory->connectionOverhead() + $requestRoom,
            );
    }

    private function requestRoom(NetworkConfig $network): int
    {
        $configured = $network->getMaxHeldRequestSize();
        if ($configured !== null && $configured > 0) {
            return $configured;
        }
        $ownLimit = $this->budget->limitFor(null);
        if ($configured === 0 || $network->getMaxRequestSize() === 0) {
            return $ownLimit;
        }

        return min(
            $ownLimit,
            HeldRequests::admissionCost($network->getMaxRequestSize()),
        );
    }
}
