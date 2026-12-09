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
     * The failure to rethrow, which is never reissued: the outcome of a statement the connection dropped is unknown.
     */
    public function translate(
        PDOException $exception,
        ?PdoTxState $state = null,
    ): StorageIoException|StorageResourceExhaustedException|PDOException {
        $error = $this->errors->of($exception);
        if ($error->isResourceExhausted()) {
            return $this->resourceExhausted(
                $exception,
                $state ?? $this->provider->txState(),
            );
        }

        if (!$error->isConnectionLost()) {
            return $exception;
        }
        if ($state === null) {
            $this->provider->discard();
        } else {
            $state->lost = true;
        }

        return new StorageIoException(
            sprintf(
                'The connection to the database was lost: %s',
                $exception->getMessage(),
            ),
            $exception,
        );
    }

    private function resourceExhausted(
        PDOException $exception,
        PdoTxState $state,
    ): StorageResourceExhaustedException {
        $failure = new StorageResourceExhaustedException($exception);
        $state->exhaust($failure);

        return $failure;
    }
}
