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

namespace FreeDSx\Ldap\Server\ServerRunner;

/**
 * Counts open connections against the server's connection limit.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface ConnectionSlotsInterface
{
    /**
     * Takes a slot unless the limit is already reached; a limit of zero or less is no limit.
     */
    public function tryAcquire(int $maxConnections): bool;

    public function release(): void;
}
