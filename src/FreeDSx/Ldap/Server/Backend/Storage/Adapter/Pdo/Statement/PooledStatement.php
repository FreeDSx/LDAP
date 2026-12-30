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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Statement;

use Closure;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTxState;
use Generator;
use PDOException;
use PDOStatement;
use Throwable;

/**
 * RAII wrapper around a PDOStatement leased from a per-query pool; returns it on destruction.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class PooledStatement
{
    private ?Closure $release;

    private ?Throwable $failed = null;

    /**
     * @param Closure(PDOException, PdoTxState): never $rethrow
     */
    public function __construct(
        private readonly PDOStatement $statement,
        Closure $release,
        private readonly Closure $rethrow,
        private readonly PdoTxState $state,
    ) {
        $this->release = $release;
    }

    public function __destruct()
    {
        if ($this->release === null) {
            return;
        }

        $release = $this->release;
        $this->release = null;

        try {
            $release($this->statement);
        } catch (Throwable) {
            // Drop the statement rather than recycling a poisoned one into the pool.
        }
    }

    public function fetch(): mixed
    {
        $this->assertUsable();

        try {
            return $this->statement->fetch();
        } catch (PDOException $e) {
            $this->fail($e);
        }
    }

    /**
     * @return Generator<int, mixed>
     */
    public function rows(): Generator
    {
        while (($row = $this->fetch()) !== false) {
            yield $row;
        }
    }

    /**
     * The first column of the next row, or null when there is no row or it holds no number.
     */
    public function fetchIntColumn(): ?int
    {
        $value = $this->fetchColumn();

        return is_numeric($value)
            ? (int) $value
            : null;
    }

    /**
     * The first column of the next row, or null when there is no row or it holds nothing.
     */
    public function fetchStringColumn(): ?string
    {
        $value = $this->fetchColumn();

        return $value !== false && is_scalar($value)
            ? (string) $value
            : null;
    }

    public function rowCount(): int
    {
        $this->assertUsable();

        return $this->statement->rowCount();
    }

    private function fetchColumn(): mixed
    {
        $this->assertUsable();

        try {
            return $this->statement->fetchColumn();
        } catch (PDOException $e) {
            $this->fail($e);
        }
    }

    private function fail(PDOException $exception): never
    {
        $this->release = null;

        try {
            ($this->rethrow)(
                $exception,
                $this->state,
            );
        } catch (Throwable $failure) {
            $this->failed = $failure;
            $this->closeCursor();

            throw $failure;
        }
    }

    private function closeCursor(): void
    {
        try {
            $this->statement->closeCursor();
        } catch (Throwable) {
            // Preserve the original failure even when releasing the cursor fails.
        }
    }

    private function assertUsable(): void
    {
        if ($this->failed !== null) {
            throw $this->failed;
        }

        $this->state->assertUsable();
    }
}
