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

namespace FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;

use function sprintf;

/**
 * The process model a server runs under.
 *
 * @api
 */
final class RunnerConfig
{
    /**
     * Accept on one worker per available CPU, up to 16.
     */
    public const AUTO_DETECT_WORKERS = 0;

    /**
     * PHP keeps part of a stack for itself, and all of a smaller one on some systems (128 KiB).
     */
    private const MIN_FIBER_STACK_SIZE = 131_072;

    private int $workers;

    private ?int $memoryLimit = null;

    private int $fiberStackSize = 262_144;

    private int $maxQueryWorkers = 8;

    public function __construct(
        private RunnerMode $mode = RunnerMode::Pcntl,
        int $workers = 1,
    ) {
        $this->setWorkers($workers);
    }

    /**
     * Coroutine handling, accepting on $workers processes, or on one per available CPU up to 16 when null.
     */
    public static function forSwoole(?int $workers = null): self
    {
        return new self(
            RunnerMode::Swoole,
            $workers ?? self::AUTO_DETECT_WORKERS,
        );
    }

    /**
     * A forked process per connection, which is not available on Windows.
     */
    public static function forPcntl(): self
    {
        return new self(RunnerMode::Pcntl);
    }

    /**
     * Fiber handling, accepting on $workers processes, or on one per available CPU up to 16 when null.
     */
    public static function forFiber(?int $workers = null): self
    {
        return new self(
            RunnerMode::Fiber,
            $workers ?? self::AUTO_DETECT_WORKERS,
        );
    }

    public function getMode(): RunnerMode
    {
        return $this->mode;
    }

    public function setMode(RunnerMode $mode): self
    {
        $this->mode = $mode;

        return $this;
    }

    /**
     * Whether one process serves many clients rather than each client having its own.
     */
    public function sharesProcess(): bool
    {
        return $this->mode->sharesProcess();
    }

    /**
     * Worker processes the Swoole and Fiber runners accept on, or 0 for one per available CPU up to 16.
     */
    public function getWorkers(): int
    {
        return $this->workers;
    }

    /**
     * Worker processes for the Swoole and Fiber runners, refused at startup if they cannot run, or 0 to detect a count.
     */
    public function setWorkers(int $workers): self
    {
        if ($workers < 0) {
            throw new InvalidArgumentException('The worker count cannot be negative.');
        }
        $this->workers = $workers;

        return $this;
    }

    /**
     * The memory the server's processes may use together in bytes, or null for no limit beyond PHP's own for each.
     */
    public function getMemoryLimit(): ?int
    {
        return $this->memoryLimit;
    }

    /**
     * The memory the server's processes may use together in bytes, or null for no limit beyond PHP's own for each.
     */
    public function setMemoryLimit(?int $bytes): self
    {
        if ($bytes !== null && $bytes < 1) {
            throw new InvalidArgumentException('The memory limit must be at least one byte, or null for no limit.');
        }
        $this->memoryLimit = $bytes;

        return $this;
    }

    /**
     * The stack in bytes that the Fiber runner serves each connection on.
     */
    public function getFiberStackSize(): int
    {
        return $this->fiberStackSize;
    }

    /**
     * The stack in bytes that the Fiber runner serves each connection on, whatever PHP itself is configured with.
     */
    public function setFiberStackSize(int $bytes): self
    {
        if ($bytes < self::MIN_FIBER_STACK_SIZE) {
            throw new InvalidArgumentException(sprintf(
                'The fiber stack size must be at least %d bytes.',
                self::MIN_FIBER_STACK_SIZE,
            ));
        }
        $this->fiberStackSize = $bytes;

        return $this;
    }

    /**
     * The most processes that the Fiber runner reads from a database with at once.
     */
    public function getMaxQueryWorkers(): int
    {
        return $this->maxQueryWorkers;
    }

    /**
     * The processes that the workers of the Fiber runner divide to read from a database, with a minimum for each.
     */
    public function setMaxQueryWorkers(int $maxQueryWorkers): self
    {
        if ($maxQueryWorkers < 1) {
            throw new InvalidArgumentException('At least one query worker is needed.');
        }
        $this->maxQueryWorkers = $maxQueryWorkers;

        return $this;
    }
}
