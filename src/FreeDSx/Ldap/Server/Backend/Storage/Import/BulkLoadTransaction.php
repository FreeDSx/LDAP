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

namespace FreeDSx\Ldap\Server\Backend\Storage\Import;

use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\Capture\ChangeRecorderInterface;

/**
 * Journals a bulk load as the last step of its transaction, as every other journaled write waits from there to its end.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class BulkLoadTransaction implements TransactionalWriteInterface
{
    public function __construct(
        private TransactionalWriteInterface $transaction,
        private ChangeRecorderInterface $recorder,
    ) {}

    public function atomic(callable $operation): mixed
    {
        return $this->transaction->atomic(function () use ($operation): mixed {
            $this->recorder->holdAdds();
            $result = $operation();
            $this->recorder->appendHeldAdds();

            return $result;
        });
    }
}
