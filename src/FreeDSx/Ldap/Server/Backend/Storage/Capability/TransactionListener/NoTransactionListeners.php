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

/**
 * Stands in for storage without transactions to listen to.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class NoTransactionListeners implements TransactionListenersInterface
{
    public function listen(
        object $key,
        TransactionListenerInterface $listener,
    ): bool {
        return false;
    }
}
