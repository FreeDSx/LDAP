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

    private int $workers;

    private ?int $memoryLimit = null;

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
     * One process that serves every client without the Swoole extension or forking.
     */
    public static function forFiber(): self
    {
        return new self(RunnerMode::Fiber);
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
     * Worker processes the Swoole runner accepts on, or 0 for one per available CPU up to 16.
     */
    public function getWorkers(): int
    {
        return $this->workers;
    }

    /**
     * Worker processes for the Swoole runner, clamped to one for in-memory storage or a unix socket.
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
}
