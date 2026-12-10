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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener;

use function spl_object_id;

/**
 * The listeners of one open transaction, the first per key, told in the order they were added how it ends.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class TransactionListenerList
{
    /**
     * @var array<int, array{object, TransactionListenerInterface}> keyed by the key's object id, holding the key
     */
    private array $listeners = [];

    public function add(
        object $key,
        TransactionListenerInterface $listener,
    ): void {
        $this->listeners[spl_object_id($key)] ??= [
            $key,
            $listener,
        ];
    }

    public function beforeCommit(): void
    {
        foreach ($this->listeners as [, $listener]) {
            $listener->beforeCommit();
        }
    }

    public function afterCommit(): void
    {
        foreach ($this->release() as $listener) {
            $listener->afterCommit();
        }
    }

    public function afterRollback(): void
    {
        foreach ($this->release() as $listener) {
            $listener->afterRollback();
        }
    }

    /**
     * @return list<TransactionListenerInterface>
     */
    private function release(): array
    {
        $listeners = [];

        foreach ($this->listeners as [, $listener]) {
            $listeners[] = $listener;
        }
        $this->listeners = [];

        return $listeners;
    }
}
