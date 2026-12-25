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

namespace FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;

/**
 * The pause between journal polls, which also bounds change-delivery latency and dead-peer detection.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class PollInterval
{
    public function __construct(
        private SleeperInterface $sleeper,
        private float $seconds = ReplicationSettings::DEFAULT_POLL_INTERVAL,
    ) {}

    public function wait(): void
    {
        $this->sleeper->sleep($this->seconds);
    }
}
