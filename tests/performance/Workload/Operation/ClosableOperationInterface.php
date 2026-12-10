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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation;

/**
 * An op that holds a connection of its own open across runs, closed when the worker disconnects.
 */
interface ClosableOperationInterface extends OperationInterface
{
    public function close(): void;
}
