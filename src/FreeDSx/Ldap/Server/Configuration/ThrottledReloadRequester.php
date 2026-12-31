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

namespace FreeDSx\Ldap\Server\Configuration;

use FreeDSx\Ldap\Server\System\Clock\ClockInterface;

/**
 * Drops a request made soon after another to keep clients from causing one reload after the other.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ThrottledReloadRequester implements ReloadRequesterInterface
{
    private const INTERVAL_SECONDS = 10;

    private ?int $requestedAt = null;

    public function __construct(
        private readonly ReloadRequesterInterface $requester,
        private readonly ClockInterface $clock,
    ) {}

    public function request(): void
    {
        $now = $this->clock->now()->getTimestamp();
        if ($this->requestedAt !== null && $now - $this->requestedAt < self::INTERVAL_SECONDS) {
            return;
        }

        $this->requestedAt = $now;
        $this->requester->request();
    }
}
