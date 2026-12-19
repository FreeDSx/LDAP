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

use FreeDSx\Ldap\Server\Backend\Storage\Exception\OperationSignalledException;

/**
 * Lets a long read stop once the client cancels, abandons or unbinds the operation it serves.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface OperationSignalInterface
{
    /**
     * When the read should next check, as a microtime, or INF when it never needs to.
     */
    public function dueAt(): float;

    /**
     * Checks for a signal at the given microtime, returning when to check next.
     *
     * @throws OperationSignalledException When the operation has been cancelled, abandoned or unbound.
     */
    public function checkpoint(float $now): float;
}
