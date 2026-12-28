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

use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerList;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use Throwable;

/**
 * Mutable transaction-depth counter bound to a single PDO connection.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class PdoTxState
{
    public int $depth = 0;

    /**
     * Set when the transaction cannot safely continue.
     */
    public bool $broken = false;

    /**
     * The failure that broke the transaction.
     */
    public ?Throwable $cause = null;

    /**
     * Set when the connection must be replaced or recovered once no transaction is open on it.
     */
    public bool $lost = false;

    public readonly TransactionListenerList $listeners;

    public function __construct()
    {
        $this->listeners = new TransactionListenerList();
    }

    /**
     * Whether the connection must be replaced or recovered and nothing still runs inside a transaction on it.
     */
    public function isReplaceable(): bool
    {
        return $this->lost && $this->depth === 0;
    }

    /**
     * Whether another caller can use the connection without meeting anything this one left behind.
     */
    public function isReusable(): bool
    {
        return $this->depth === 0
            && !$this->broken
            && !$this->lost;
    }

    public function markBroken(Throwable $cause): void
    {
        $this->broken = true;
        $this->cause ??= $cause;
    }

    public function assertUsable(): void
    {
        if ($this->broken) {
            throw $this->cause ?? new StorageIoException('The transaction was rolled back.');
        }
    }

    /**
     * Breaks an open transaction; whether its connection is replaced waits until the outermost frame unwinds.
     */
    public function exhaust(StorageResourceExhaustedException $cause): void
    {
        if ($this->depth === 0) {
            return;
        }

        $this->markBroken($cause);
    }

    public function clearBroken(): void
    {
        $this->broken = false;
        $this->cause = null;
    }
}
