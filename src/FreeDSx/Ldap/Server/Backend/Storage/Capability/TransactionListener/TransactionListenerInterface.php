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
 * Work tied to how the outermost transaction it was registered in ends.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface TransactionListenerInterface
{
    /**
     * Runs inside the transaction just before it commits.
     *
     * Note: A failure here rolls the transaction back.
     */
    public function beforeCommit(): void;

    /**
     * Runs once the transaction has committed.
     *
     * Note: It must not throw. The write it follows already stands.
     */
    public function afterCommit(): void;

    /**
     * Runs once the transaction has rolled back.
     *
     * Note: It must not throw.
     */
    public function afterRollback(): void;
}
