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

namespace FreeDSx\Ldap\Server\Backend\Write\Schema;

use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;

/**
 * Checks the schema once at the start of each transaction, for writes that do not go through the write handlers.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CurrentSchemaTransaction implements TransactionalWriteInterface
{
    public function __construct(
        private TransactionalWriteInterface $transaction,
        private CurrentSchemaGuard $schema,
    ) {}

    public function atomic(callable $operation): mixed
    {
        return $this->transaction->atomic(function () use ($operation): mixed {
            $this->schema->assertCurrent();

            return $operation();
        });
    }
}
