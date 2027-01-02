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

namespace Tests\Support\FreeDSx\Ldap\Backend\Storage;

use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use PDOException;

/**
 * Test double that rolls back the outermost transaction at one of the writes inside it and runs it again.
 */
final class ConflictingTransaction implements TransactionalWriteInterface
{
    private bool $isOpen = false;

    private int $writes = 0;

    public function __construct(
        private readonly TransactionalWriteInterface $inner,
        private readonly int $conflictsAt,
    ) {}

    public function atomic(callable $operation): mixed
    {
        if ($this->isOpen) {
            return $this->write($operation);
        }
        $this->isOpen = true;

        try {
            return $this->inner->atomic($operation);
        } catch (PDOException) {
            return $this->inner->atomic($operation);
        } finally {
            $this->isOpen = false;
        }
    }

    private function write(callable $operation): mixed
    {
        $this->writes++;
        if ($this->writes === $this->conflictsAt) {
            throw new PDOException('The write conflicts with another one.');
        }

        return $this->inner->atomic($operation);
    }
}
