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
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\PendingChange;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalInterface;

/**
 * Transaction listener that journals a change of its own once the transaction commits.
 */
final readonly class AppendingTransactionListener implements TransactionListenerInterface
{
    public function __construct(
        private ChangeJournalInterface $journal,
        private PendingChange $change,
    ) {}

    public function beforeCommit(): void {}

    public function afterCommit(): void
    {
        $this->journal->append($this->change);
    }

    public function afterRollback(): void {}
}
