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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability\ConnectionLease;

use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;

/**
 * Leaves the storage connection to the other clients while one of them sleeps.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConnectionReleasingSleeper implements SleeperInterface
{
    public function __construct(
        private SleeperInterface $sleeper,
        private ConnectionLeaseInterface $storageConnection,
    ) {}

    public function sleep(float $seconds): void
    {
        $this->storageConnection->release();
        $this->sleeper->sleep($seconds);
    }
}
