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
use FreeDSx\Ldap\Server\ServerRunner\ConnectionCeiling;

/**
 * A process that waits on all of its clients at once may be able to watch fewer than the connection limit allows.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WatchedStreamLimitAdvisory implements AdvisoryInterface
{
    public function __construct(
        private NetworkConfig $network,
        private ConnectionCeiling $ceiling,
    ) {}

    public function warnings(): array
    {
        $maxConnections = $this->network->getMaxConnections();
        if (!$this->ceiling->isReachedBefore($maxConnections)) {
            return [];
        }

        return [
            InitializationWarning::concurrencyLimited(
                ConcurrencyLimitReason::WatchedStreamLimit,
                [
                    'watched_stream_limit' => $this->ceiling->watchableStreams(),
                    'max_connections' => $this->ceiling->applyTo($maxConnections),
                ],
            ),
        ];
    }
}
