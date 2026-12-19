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

namespace FreeDSx\Ldap\Server\Backend\Storage\Search\Options;

/**
 * A read that no client signal can stop, such as one the server makes for itself.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NoOperationSignal implements OperationSignalInterface
{
    public function dueAt(): float
    {
        return INF;
    }

    public function checkpoint(float $now): float
    {
        return INF;
    }
}
