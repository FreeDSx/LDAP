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

use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Dialect\Contract\PdoTransactionDialectInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Error\PdoErrorFactory;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\TransactionListener\TransactionListenerInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageBusyException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageIoException;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\StorageResourceExhaustedException;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\BlockingSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use PDO;
use PDOException;
use Throwable;

/**
 * Runs a callable inside a savepoint-aware transaction, shared by a storage adapter and its change journal.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PdoTransactor
{
    public function __construct(
        private PdoConnectionProviderInterface $provider,
        private PdoTransactionDialectInterface $dialect,
        private PdoErrorFactory $errors,
        private ConnectionLoss $connectionLoss,
        private SleeperInterface $sleeper = new BlockingSleeper(),
        private int $maxRetries = 15,
        private ExponentialBackoff $backoff = new ExponentialBackoff(
            base: 0.001,
            max: 0.05,
        ),
    ) {}

    /**
     * Runs within the caller's open transaction, starting one only when none is active.
     *
     * @template TResult
     *
     * @param callable(): TResult $operation
     *
     * @return TResult
     * @throws StorageResourceExhaustedException when the database exhausts its available resources
     */
    public function joinAtomic(callable $operation): mixed
    {
        $state = $this->provider->txState();
        if ($state->depth === 0) {
            return $this->atomic($operation);
        }

        $state->assertUsable();

        try {
            return $operation();
        } catch (Throwable $e) {
            throw $this->resourceFailure(
                $e,
                $state,
            );
        }
    }

    /**
     * Runs the operation in a transaction, reissuing it when the database rejects it as a transient conflict.
     *
     * @template TResult
     *
     * @param callable(): TResult $operation
     *
     * @return TResult what the operation produced, once it has committed
     *
     * @throws StorageBusyException when the conflict outlasts the retry budget, or another transaction keeps a lock too long
     * @throws StorageIoException when the connection to the database is lost
     * @throws StorageResourceExhaustedException when the database exhausts its available resources
     * @throws PDOException when the failure is not a transient conflict, or the transaction is nested
     */
    public function atomic(callable $operation): mixed
    {
        $attempt = 0;

        while (true) {
            try {
                return $this->runAtomic($operation);
            } catch (PDOException $e) {
                if (!$this->isReissuable($e)) {
                    $this->connectionLoss->rethrow($e);
                }

                $attempt++;

                if ($attempt > $this->maxRetries) {
                    throw new StorageBusyException(
                        'The transaction kept conflicting with concurrent writes.',
                        $e,
                    );
                }

                $this->sleeper->sleep($this->backoff->delayFor($attempt));
            }
        }
    }

    /**
     * Whether a transaction is open on this connection for the listener to wait on.
     */
    public function listen(
        object $key,
        TransactionListenerInterface $listener,
    ): bool {
        $state = $this->provider->txState();
        if ($state->depth === 0) {
            return false;
        }
        $state->listeners->add(
            $key,
            $listener,
        );

        return true;
    }

    /**
     * Only the outermost transaction can be reissued, since a savepoint cannot be replayed on its own.
     */
    private function isReissuable(PDOException $exception): bool
    {
        return $this->provider->txState()->depth === 0
            && $this->errors->of($exception)->isRetryableConflict();
    }

    /**
     * @template TResult
     *
     * @param callable(): TResult $operation
     *
     * @return TResult
     */
    private function runAtomic(callable $operation): mixed
    {
        $pdo = $this->provider->get();
        $txState = $this->provider->txState();

        $depth = $txState->depth++;
        $began = false;
        $rolledBack = false;

        try {
            $this->begin(
                $pdo,
                $depth,
            );
            $began = true;

            $produced = $operation();

            if ($depth === 0) {
                $txState->listeners->beforeCommit();
            }
            $this->finish(
                $pdo,
                $txState,
                $depth,
            );
        } catch (Throwable $e) {
            $rolledBack = true;
            $cause = $this->resourceFailure(
                $e,
                $txState,
            );

            $this->unwind(
                $pdo,
                $txState,
                $depth,
                $began,
                $cause,
            );
            $this->confirmRecovery(
                $pdo,
                $txState,
                $depth,
            );

            throw $txState->cause instanceof StorageResourceExhaustedException
                ? $txState->cause
                : $cause;
        } finally {
            $txState->depth--;
            if ($txState->depth === 0 && !$txState->lost) {
                $txState->clearBroken();
            }
            if ($depth === 0 && $rolledBack) {
                $txState->listeners->afterRollback();
            }
        }

        if ($depth === 0) {
            $txState->listeners->afterCommit();
        }

        return $produced;
    }

    /**
     * A broken transaction may have ended or stayed open; only a connection still inside one is replaced.
     */
    private function confirmRecovery(
        PDO $pdo,
        PdoTxState $txState,
        int $depth,
    ): void {
        if ($depth > 0 || !$txState->broken) {
            return;
        }
        if ($this->dialect->isOutsideTransaction($pdo)) {
            return;
        }

        $txState->lost = true;
    }

    private function resourceFailure(
        Throwable $cause,
        PdoTxState $state,
    ): Throwable {
        $failure = $this->isResourceExhausted($cause)
            ? new StorageResourceExhaustedException($cause)
            : $cause;

        if ($failure instanceof StorageResourceExhaustedException) {
            $state->exhaust($failure);
        }

        return $failure;
    }

    /**
     * @phpstan-assert-if-true =PDOException $failure
     */
    private function isResourceExhausted(Throwable $failure): bool
    {
        return $failure instanceof PDOException
            && $this->errors->of($failure)->isResourceExhausted();
    }

    /**
     * Opens the outermost transaction, or a savepoint for anything nested inside it.
     */
    private function begin(
        PDO $pdo,
        int $depth,
    ): void {
        if ($depth === 0) {
            $this->dialect->beginTransaction($pdo);

            return;
        }

        $pdo->exec("SAVEPOINT {$this->savepointName($depth)}");
    }

    /**
     * Closes the frame only if the transaction is still usable.
     */
    private function finish(
        PDO $pdo,
        PdoTxState $txState,
        int $depth,
    ): void {
        $txState->assertUsable();

        if ($depth > 0) {
            $pdo->exec("RELEASE SAVEPOINT {$this->savepointName($depth)}");

            return;
        }

        $this->dialect->commit($pdo);
    }

    /**
     * Undoes the frame, marking the transaction unusable when it cannot be unwound.
     */
    private function unwind(
        PDO $pdo,
        PdoTxState $txState,
        int $depth,
        bool $began,
        Throwable $cause,
    ): void {
        // Savepoint creation itself failed; the outer transaction is now in an unknown state and must not be committed.
        if (!$began && $depth > 0) {
            $txState->markBroken($cause);

            return;
        }

        if (!$began) {
            return;
        }

        // Memory exhaustion may have discarded the entire transaction, not just this savepoint.
        if ($depth > 0 && $txState->cause instanceof StorageResourceExhaustedException) {
            return;
        }

        try {
            if ($depth === 0) {
                $this->dialect->rollBack($pdo);
            } else {
                $pdo->exec("ROLLBACK TO SAVEPOINT {$this->savepointName($depth)}");
            }
        } catch (Throwable $failure) {
            // A failed unwind stops the outer transaction committing; running out of memory here fails it outright.
            $this->resourceFailure(
                $failure,
                $txState,
            );
            $txState->markBroken($cause);
        }
    }

    private function savepointName(int $depth): string
    {
        return "sp_{$depth}";
    }
}
