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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Pool;

use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoDriver;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;

use function intdiv;
use function max;
use function min;

/**
 * The most query workers a server runs, and the part of its memory that they may use.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class WorkerLimits
{
    /**
     * Writes to the same rows wait for each other, however many workers there are.
     */
    private const MAX_WRITERS = 4;

    /**
     * Lets other reads of a process go on during a long one.
     */
    private const MIN_READERS_OF_PROCESS = 2;

    /**
     * One part in this many of the server's memory is kept for the workers.
     */
    private const MEMORY_PARTS = 4;

    /**
     * What a worker needs for the largest entry allowed by default, in bytes (64 MiB).
     */
    private const MIN_MEMORY = 67_108_864;

    /**
     * @param bool $takeEveryRead Whether short reads run in a worker too.
     * @param int $processes How many server processes run this many workers each.
     */
    public function __construct(
        private int $readers = 0,
        private int $writers = 0,
        private bool $takeEveryRead = true,
        private int $processes = 1,
    ) {}

    public static function of(
        RunnerConfig $runner,
        StorageConfigInterface $storage,
    ): self {
        $isNeeded = $runner->getMode() === RunnerMode::Fiber
            && $storage instanceof PdoConfig
            && $storage->isMultiProcessSafe();

        if (!$isNeeded) {
            return new self();
        }

        return match ($storage->getDriver()) {
            // A short read is over sooner than a worker could be asked for it.
            PdoDriver::Sqlite => new self(
                $runner->getMaxQueryWorkers(),
                1,
                takeEveryRead: false,
            ),
            PdoDriver::Mysql => new self(
                $runner->getMaxQueryWorkers(),
                self::MAX_WRITERS,
            ),
        };
    }

    /**
     * The limits of one of several server processes, with enough for each even when that adds up to more.
     */
    public function dividedAmong(int $processes): self
    {
        return new self(
            max(
                min(
                    $this->readers,
                    self::MIN_READERS_OF_PROCESS,
                ),
                intdiv(
                    $this->readers,
                    $processes,
                ),
            ),
            max(
                min(
                    $this->writers,
                    1,
                ),
                intdiv(
                    $this->writers,
                    $processes,
                ),
            ),
            $this->takeEveryRead,
            // One more process runs the background tasks.
            $processes > 1 ? $processes + 1 : 1,
        );
    }

    public function areNeeded(): bool
    {
        return $this->total() > 0;
    }

    /**
     * Whether the server itself reads nothing from the database while it runs.
     */
    public function takeEveryRead(): bool
    {
        return $this->areNeeded() && $this->takeEveryRead;
    }

    public function readers(): int
    {
        return $this->readers;
    }

    public function writers(): int
    {
        return $this->writers;
    }

    public function total(): int
    {
        return $this->readers + $this->writers;
    }

    /**
     * The bytes each worker may use, or null without a limit.
     */
    public function memoryOfEach(?int $serverMemory): ?int
    {
        return $serverMemory === null || !$this->areNeeded()
            ? null
            : max(
                self::MIN_MEMORY,
                intdiv(
                    $serverMemory,
                    self::MEMORY_PARTS * $this->total() * $this->processes,
                ),
            );
    }

    /**
     * The bytes of the server's memory that are not kept for the workers, or null without a limit.
     */
    public function memoryLeft(?int $serverMemory): ?int
    {
        return $serverMemory === null || !$this->areNeeded()
            ? $serverMemory
            : $serverMemory - intdiv(
                $serverMemory,
                self::MEMORY_PARTS,
            );
    }
}
