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
 * Storage whose transactions take listeners for how they end.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface TransactionListenersInterface
{
    /**
     * Whether a transaction is open to listen to.
     *
     * Note: Only the first listener per key is kept until that transaction ends.
     */
    public function listen(
        object $key,
        TransactionListenerInterface $listener,
    ): bool;
}
