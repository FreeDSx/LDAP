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

use Closure;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use LogicException;

/**
 * Test double that rolls back the first transaction once its operation finishes and runs that operation again.
 */
final class ReissuingTransaction implements TransactionalWriteInterface
{
    private bool $reissued = false;

    /**
     * @param Closure(): void $betweenAttempts Runs once the first attempt is rolled back, before the second begins.
     */
    public function __construct(
        private readonly TransactionalWriteInterface $inner,
        private readonly Closure $betweenAttempts,
    ) {}

    public function atomic(callable $operation): mixed
    {
        if ($this->reissued) {
            return $this->inner->atomic($operation);
        }
        $this->reissued = true;
        $discarded = new LogicException('The first attempt is rolled back.');

        try {
            $this->inner->atomic(static function () use ($operation, $discarded): never {
                $operation();

                throw $discarded;
            });
        } catch (LogicException $e) {
            if ($e !== $discarded) {
                throw $e;
            }
        }
        ($this->betweenAttempts)();

        return $this->inner->atomic($operation);
    }
}
