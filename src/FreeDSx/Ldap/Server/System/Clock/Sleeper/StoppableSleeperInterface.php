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

namespace FreeDSx\Ldap\Server\System\Clock\Sleeper;

/**
 * A sleeper a stopping task can wake, so a stop never waits out the sleep in progress.
 */
interface StoppableSleeperInterface extends SleeperInterface
{
    /**
     * Ends the sleep in progress and makes every later sleep return at once.
     */
    public function stop(): void;
}
