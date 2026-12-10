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

namespace Tests\Support\FreeDSx\Ldap\Storage;

use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerInterface;
use RuntimeException;

/**
 * Transaction listener that fails just before the commit and records what it heard after.
 */
final class FailingTransactionListener implements TransactionListenerInterface
{
    /**
     * @var list<string>
     */
    public array $heard = [];

    public function beforeCommit(): void
    {
        throw new RuntimeException('the listener refused the commit');
    }

    public function afterCommit(): void
    {
        $this->heard[] = 'afterCommit';
    }

    public function afterRollback(): void
    {
        $this->heard[] = 'afterRollback';
    }
}
