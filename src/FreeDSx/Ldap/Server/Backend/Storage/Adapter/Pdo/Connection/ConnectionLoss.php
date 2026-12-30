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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection;

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use PDOException;

/**
 * Translates failures affecting the connection or its transaction state.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ConnectionLoss
{
    public function __construct(
        private PdoConnectionProviderInterface $provider,
        private PdoErrorFactory $errors,
    ) {}

    /**
     * A statement on a lost connection is never reissued, since its outcome is unknown.
     *
     * @throws StorageBusyException when another transaction keeps a lock too long
     * @throws StorageIoException when the connection to the database is lost
     * @throws StorageResourceExhaustedException when the database exhausts its available resources
     * @throws PDOException when the failure is none of these
     */
    public function rethrow(
        PDOException $exception,
        ?PdoTxState $state = null,
    ): never {
        $error = $this->errors->of($exception);
        if ($error->isResourceExhausted()) {
            $this->throwExhausted(
                $exception,
                $state ?? $this->provider->txState(),
            );
        }
        if ($error->isLockWaitExpired()) {
            throw new StorageBusyException(
                'Another transaction kept a lock for too long.',
                $exception,
            );
        }

        if (!$error->isConnectionLost()) {
            throw $exception;
        }
        if ($state === null) {
            $this->provider->discard();
        } else {
            $state->lost = true;
        }

        throw new StorageIoException(
            sprintf(
                'The connection to the database was lost: %s',
                $exception->getMessage(),
            ),
            $exception,
        );
    }

    private function throwExhausted(
        PDOException $exception,
        PdoTxState $state,
    ): never {
        $failure = new StorageResourceExhaustedException($exception);
        $state->exhaust($failure);

        throw $failure;
    }
}
