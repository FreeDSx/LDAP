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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use Closure;
use PDO;

/**
 * Resolves a PDO connection and its transaction state for the current execution context.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface PdoConnectionProviderInterface
{
    public function get(): PDO;

    public function txState(): PdoTxState;

    /**
     * Registers a listener notified as a connection is closed.
     *
     * @param Closure(PDO): void $listener
     */
    public function onConnectionClosed(Closure $listener): void;

    /**
     * Discard any cached connection and transaction state a new connection can replace.
     */
    public function reset(): void;

    /**
     * Marks the connection as dropped by the database; its next use outside a transaction replaces or recovers it.
     */
    public function discard(): void;

    /**
     * Runs the read on a connection of its own, away from any transaction or open result the current one holds.
     *
     * @template TResult
     * @param Closure(): TResult $read
     * @return TResult
     */
    public function apart(Closure $read): mixed;

    /**
     * Leaves the connection to other callers until this one next asks for one.
     */
    public function release(): void;
}
